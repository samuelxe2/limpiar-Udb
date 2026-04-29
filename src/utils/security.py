"""
Security Module
Funciones de seguridad y validación para USB Malware Cleaner
"""

import os
import hashlib
import logging
import platform
import subprocess
from pathlib import Path
from typing import List, Dict, Optional, Tuple
import stat


class SecurityManager:
    """Gestor de seguridad para operaciones críticas"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.system = platform.system()
        
        # Lista de archivos críticos del sistema que nunca deben ser modificados
        self.critical_system_files = self._get_critical_system_files()
        
        # Extensiones de archivo potencialmente peligrosas
        self.dangerous_extensions = {
            '.exe', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse',
            '.wsf', '.wsh', '.ps1', '.ps1xml', '.ps2', '.psc1',
            '.msc', '.scr', '.com', '.pif', '.hta', '.cpl',
            '.jar', '.py', '.pyc', '.pyw', '.rb', '.pl', '.sh'
        }
    
    def _get_critical_system_files(self) -> List[str]:
        """Obtener lista de archivos críticos del sistema"""
        critical_files = []
        
        try:
            if self.system == "Windows":
                # Archivos críticos de Windows
                system_root = os.environ.get('SYSTEMROOT', 'C:\\Windows')
                critical_files.extend([
                    os.path.join(system_root, 'System32', 'ntoskrnl.exe'),
                    os.path.join(system_root, 'System32', 'kernel32.dll'),
                    os.path.join(system_root, 'System32', 'user32.dll'),
                    os.path.join(system_root, 'System32', 'advapi32.dll'),
                    os.path.join(system_root, 'explorer.exe'),
                    os.path.join(system_root, 'regedit.exe')
                ])
            
            elif self.system == "Linux":
                # Archivos críticos de Linux
                critical_files.extend([
                    '/bin/bash',
                    '/bin/sh',
                    '/usr/bin/sudo',
                    '/etc/passwd',
                    '/etc/shadow',
                    '/boot/vmlinuz',
                    '/lib/libc.so.6'
                ])
            
        except Exception as e:
            self.logger.error(f"Error al obtener archivos críticos del sistema: {e}")
        
        return critical_files
    
    def validate_file_access(self, file_path: str, required_permissions: str = 'read') -> Tuple[bool, str]:
        """
        Validar si se puede acceder de forma segura a un archivo
        
        Args:
            file_path (str): Ruta del archivo a validar
            required_permissions (str): Permisos requeridos ('read', 'write', 'execute')
            
        Returns:
            Tuple[bool, str]: (es_seguro, mensaje)
        """
        try:
            # Verificar que el archivo existe
            if not os.path.exists(file_path):
                return False, f"El archivo no existe: {file_path}"
            
            # Verificar que no es un archivo crítico del sistema
            if self._is_critical_system_file(file_path):
                return False, f"El archivo es crítico del sistema y no debe ser accedido: {file_path}"
            
            # Verificar que el archivo no es un enlace simbólico a un archivo crítico
            if os.path.islink(file_path):
                real_path = os.path.realpath(file_path)
                if self._is_critical_system_file(real_path):
                    return False, f"El enlace simbólico apunta a un archivo crítico del sistema: {file_path}"
            
            # Verificar permisos según lo requerido
            if required_permissions == 'read':
                if not os.access(file_path, os.R_OK):
                    return False, f"No se tienen permisos de lectura para: {file_path}"
            
            elif required_permissions == 'write':
                if not os.access(file_path, os.W_OK):
                    return False, f"No se tienen permisos de escritura para: {file_path}"
            
            elif required_permissions == 'execute':
                # Nunca permitir ejecución de archivos de USB
                return False, f"No se permite la ejecución de archivos desde dispositivos USB: {file_path}"
            
            # Verificar que el archivo no es demasiado grande (para evitar problemas de memoria)
            try:
                file_size = os.path.getsize(file_path)
                max_safe_size = 100 * 1024 * 1024  # 100MB
                
                if file_size > max_safe_size:
                    return False, f"El archivo es demasiado grande para procesamiento seguro: {file_size} bytes"
            
            except OSError:
                return False, f"No se puede determinar el tamaño del archivo: {file_path}"
            
            return True, f"Acceso válido y seguro para {required_permissions}: {file_path}"
            
        except Exception as e:
            self.logger.error(f"Error al validar acceso a archivo {file_path}: {e}")
            return False, f"Error al validar acceso: {str(e)}"
    
    def _is_critical_system_file(self, file_path: str) -> bool:
        """Verificar si un archivo es crítico del sistema"""
        try:
            # Normalizar la ruta
            normalized_path = os.path.normpath(file_path).lower()
            
            # Verificar contra lista de archivos críticos
            for critical_file in self.critical_system_files:
                if normalized_path == os.path.normpath(critical_file).lower():
                    return True
            
            # Verificar si está en directorios críticos
            critical_dirs = []
            if self.system == "Windows":
                system_root = os.environ.get('SYSTEMROOT', 'C:\\Windows').lower()
                critical_dirs.extend([
                    system_root,
                    os.path.join(system_root, 'system32'),
                    os.path.join(system_root, 'syswow64')
                ])
            
            elif self.system == "Linux":
                critical_dirs.extend([
                    '/bin', '/sbin', '/usr/bin', '/usr/sbin',
                    '/etc', '/boot', '/lib', '/lib64', '/usr/lib'
                ])
            
            for critical_dir in critical_dirs:
                if normalized_path.startswith(critical_dir.lower()):
                    return True
            
            return False
            
        except Exception:
            return False
    
    def validate_usb_device(self, device_path: str) -> Tuple[bool, str]:
        """
        Validar que un dispositivo es seguro para analizar
        
        Args:
            device_path (str): Ruta del dispositivo USB
            
        Returns:
            Tuple[bool, str]: (es_seguro, mensaje)
        """
        try:
            # Verificar que el dispositivo existe
            if not os.path.exists(device_path):
                return False, f"El dispositivo no existe: {device_path}"
            
            # Verificar que es un directorio válido
            if not os.path.isdir(device_path):
                return False, f"La ruta no es un directorio válido: {device_path}"
            
            # Verificar que no es un directorio del sistema
            if self._is_system_directory(device_path):
                return False, f"El directorio es parte del sistema operativo: {device_path}"
            
            # Verificar que el dispositivo es removible (USB)
            if not self._is_removable_device(device_path):
                return False, f"El dispositivo no parece ser un USB removible: {device_path}"
            
            # Verificar que no está en uso por procesos críticos
            if self._is_in_use_by_critical_process(device_path):
                return False, f"El dispositivo está en uso por procesos del sistema: {device_path}"
            
            return True, f"Dispositivo USB válido y seguro para análisis: {device_path}"
            
        except Exception as e:
            self.logger.error(f"Error al validar dispositivo USB {device_path}: {e}")
            return False, f"Error al validar dispositivo: {str(e)}"
    
    def _is_system_directory(self, directory_path: str) -> bool:
        """Verificar si un directorio es parte del sistema"""
        try:
            normalized_path = os.path.normpath(directory_path).lower()
            
            # Lista de directorios del sistema
            system_dirs = []
            
            if self.system == "Windows":
                system_root = os.environ.get('SYSTEMROOT', 'C:\\Windows').lower()
                program_files = os.environ.get('PROGRAMFILES', 'C:\\Program Files').lower()
                program_files_x86 = os.environ.get('PROGRAMFILES(X86)', 'C:\\Program Files (x86)').lower()
                
                system_dirs.extend([
                    system_root,
                    program_files,
                    program_files_x86,
                    'c:\\windows',
                    'c:\\program files',
                    'c:\\program files (x86)',
                    'c:\\users\\default',
                    'c:\\recovery'
                ])
            
            elif self.system == "Linux":
                system_dirs.extend([
                    '/', '/bin', '/sbin', '/usr', '/etc', '/dev', '/proc', '/sys',
                    '/boot', '/lib', '/lib64', '/usr/bin', '/usr/sbin', '/usr/lib',
                    '/root', '/var', '/tmp'
                ])
            
            for sys_dir in system_dirs:
                if normalized_path.startswith(sys_dir):
                    return True
            
            return False
            
        except Exception:
            return True  # Por seguridad, asumir que es del sistema si hay error
    
    def _is_removable_device(self, device_path: str) -> bool:
        """Verificar si el dispositivo es removible (USB)"""
        try:
            if self.system == "Windows":
                # En Windows, verificar mediante WMIC
                drive_letter = device_path[0].upper() if len(device_path) > 0 else ''
                if drive_letter and drive_letter.isalpha():
                    result = subprocess.run([
                        'wmic', 'logicaldisk', 'where', f'deviceid="{drive_letter}:"',
                        'get', 'drivetype', '/value'
                    ], capture_output=True, text=True, timeout=10)
                    
                    # 2 = Removable disk
                    return '2' in result.stdout
            
            elif self.system == "Linux":
                # En Linux, verificar puntos de montaje típicos de USB
                normalized_path = device_path.lower()
                usb_indicators = ['/media/', '/mnt/', '/run/media/']
                
                for indicator in usb_indicators:
                    if indicator in normalized_path:
                        return True
            
            return False
            
        except Exception:
            return False
    
    def _is_in_use_by_critical_process(self, device_path: str) -> bool:
        """Verificar si el dispositivo está en uso por procesos críticos"""
        try:
            if self.system == "Windows":
                # Verificar si hay handles abiertos en el dispositivo
                result = subprocess.run([
                    'handle.exe', device_path
                ], capture_output=True, text=True, timeout=15)
                
                if result.returncode == 0:
                    # Analizar salida para verificar procesos críticos
                    output_lines = result.stdout.split('\n')
                    for line in output_lines:
                        if any(critical in line.lower() for critical in ['system', 'svchost', 'lsass', 'winlogon']):
                            return True
            
            elif self.system == "Linux":
                # Usar lsof para verificar procesos que usan el dispositivo
                result = subprocess.run([
                    'lsof', device_path
                ], capture_output=True, text=True, timeout=15)
                
                if result.returncode == 0:
                    output_lines = result.stdout.split('\n')
                    for line in output_lines:
                        if any(critical in line.lower() for critical in ['systemd', 'kernel', 'init']):
                            return True
            
            return False
            
        except (subprocess.TimeoutExpired, FileNotFoundError):
            # Si no se puede verificar, asumir que no está en uso
            return False
        except Exception:
            return False
    
    def calculate_file_hash(self, file_path: str, algorithm: str = 'sha256') -> Optional[str]:
        """
        Calcular hash de archivo de forma segura
        
        Args:
            file_path (str): Ruta del archivo
            algorithm (str): Algoritmo de hash (md5, sha1, sha256)
            
        Returns:
            Optional[str]: Hash del archivo o None si hay error
        """
        try:
            # Validar acceso al archivo primero
            is_valid, message = self.validate_file_access(file_path, 'read')
            if not is_valid:
                self.logger.warning(f"No se puede calcular hash: {message}")
                return None
            
            # Calcular hash
            hash_obj = hashlib.new(algorithm)
            
            with open(file_path, 'rb') as f:
                # Leer en chunks para archivos grandes
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_obj.update(chunk)
            
            return hash_obj.hexdigest()
            
        except Exception as e:
            self.logger.error(f"Error al calcular hash de {file_path}: {e}")
            return None
    
    def is_dangerous_extension(self, file_path: str) -> bool:
        """
        Verificar si la extensión de archivo es potencialmente peligrosa
        
        Args:
            file_path (str): Ruta del archivo
            
        Returns:
            bool: True si la extensión es peligrosa
        """
        try:
            file_ext = os.path.splitext(file_path)[1].lower()
            return file_ext in self.dangerous_extensions
        except Exception:
            return False
    
    def sanitize_path(self, path: str) -> str:
        """
        Sanitizar una ruta de archivo para prevenir path traversal
        
        Args:
            path (str): Ruta a sanitizar
            
        Returns:
            str: Ruta sanitizada
        """
        try:
            # Eliminar caracteres peligrosos
            dangerous_chars = ['<', '>', ':', '"', '|', '?', '*']
            sanitized = path
            
            for char in dangerous_chars:
                sanitized = sanitized.replace(char, '_')
            
            # Eliminar secuencias de path traversal
            sanitized = sanitized.replace('..', '_')
            sanitized = sanitized.replace('//', '/')
            
            # Limitar longitud
            max_length = 255
            if len(sanitized) > max_length:
                sanitized = sanitized[:max_length]
            
            return sanitized
            
        except Exception:
            return "invalid_path"
    
    def check_file_permissions(self, file_path: str) -> Dict[str, any]:
        """
        Verificar permisos de archivo de forma detallada
        
        Args:
            file_path (str): Ruta del archivo
            
        Returns:
            Dict[str, any]: Información de permisos
        """
        try:
            if not os.path.exists(file_path):
                return {'error': 'File not found'}
            
            file_stat = os.stat(file_path)
            
            # Análisis de permisos
            permissions = {
                'readable': os.access(file_path, os.R_OK),
                'writable': os.access(file_path, os.W_OK),
                'executable': os.access(file_path, os.X_OK),
                'exists': os.path.exists(file_path),
                'is_file': os.path.isfile(file_path),
                'is_directory': os.path.isdir(file_path),
                'is_link': os.path.islink(file_path),
                'size': file_stat.st_size,
                'mode': oct(file_stat.st_mode),
                'uid': file_stat.st_uid,
                'gid': file_stat.st_gid
            }
            
            if self.system != "Windows":
                # Información adicional para sistemas Unix
                try:
                    import pwd
                    import grp
                    
                    permissions['owner'] = pwd.getpwuid(file_stat.st_uid).pw_name
                    permissions['group'] = grp.getgrgid(file_stat.st_gid).gr_name
                except (ImportError, KeyError):
                    permissions['owner'] = str(file_stat.st_uid)
                    permissions['group'] = str(file_stat.st_gid)
            
            return permissions
            
        except Exception as e:
            self.logger.error(f"Error al verificar permisos de {file_path}: {e}")
            return {'error': str(e)}
    
    def create_secure_temp_file(self, prefix: str = "usb_cleaner_", suffix: str = ".tmp") -> Optional[str]:
        """
        Crear archivo temporal de forma segura
        
        Args:
            prefix (str): Prefijo del nombre de archivo
            suffix (str): Sufijo del nombre de archivo
            
        Returns:
            Optional[str]: Ruta del archivo temporal o None si hay error
        """
        try:
            # Crear archivo temporal con permisos restrictivos
            temp_file = tempfile.NamedTemporaryFile(
                mode='w+b',
                prefix=prefix,
                suffix=suffix,
                delete=False
            )
            
            temp_path = temp_file.name
            temp_file.close()
            
            # Establecer permisos restrictivos (solo lectura/escritura para el propietario)
            if self.system != "Windows":
                os.chmod(temp_path, stat.S_IRUSR | stat.S_IWUSR)
            
            return temp_path
            
        except Exception as e:
            self.logger.error(f"Error al crear archivo temporal seguro: {e}")
            return None
    
    def secure_delete_file(self, file_path: str, passes: int = 3) -> bool:
        """
        Eliminar archivo de forma segura (sobrescribiendo datos)
        
        Args:
            file_path (str): Ruta del archivo a eliminar
            passes (int): Número de sobrescrituras
            
        Returns:
            bool: True si la eliminación fue exitosa
        """
        try:
            if not os.path.exists(file_path) or not os.path.isfile(file_path):
                return False
            
            # Obtener tamaño del archivo
            file_size = os.path.getsize(file_path)
            
            # Sobrescribir con datos aleatorios
            with open(file_path, 'wb') as f:
                for _ in range(passes):
                    # Generar datos aleatorios
                    random_data = os.urandom(min(file_size, 1024 * 1024))  # Max 1MB a la vez
                    
                    # Escribir en bloques
                    for i in range(0, file_size, len(random_data)):
                        write_size = min(len(random_data), file_size - i)
                        f.seek(i)
                        f.write(random_data[:write_size])
                    
                    f.flush()
                    os.fsync(f.fileno())
            
            # Eliminar archivo
            os.remove(file_path)
            
            self.logger.info(f"Archivo eliminado de forma segura: {file_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error al eliminar archivo de forma segura {file_path}: {e}")
            return False


# Import tempfile for secure_temp_file function
import tempfile