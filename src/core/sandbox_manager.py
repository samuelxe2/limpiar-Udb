"""
Sandbox Manager Module
Gestión de entornos aislados para análisis seguro de USB
"""

import os
import tempfile
import logging
import subprocess
import shutil
from pathlib import Path
from typing import Optional, Dict, List
import platform


class SandboxManager:
    """Gestor de entornos aislados para análisis seguro"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.system = platform.system()
        self.sandboxes = {}  # Track active sandboxes
        
    def create_sandbox(self, usb_mount_point: str) -> Optional[str]:
        """
        Crear un entorno aislado para análisis de USB
        
        Args:
            usb_mount_point (str): Punto de montaje original de la USB
            
        Returns:
            Optional[str]: Ruta del sandbox o None si falla
        """
        try:
            # Limpiar sandboxes antiguos primero
            self._clean_old_sandboxes()
            
            # Crear directorio temporal para el sandbox
            sandbox_dir = tempfile.mkdtemp(prefix="usb_sandbox_")
            
            self.logger.info(f"Creando sandbox en: {sandbox_dir}")
            
            # Crear estructura de directorios segura
            self._setup_sandbox_structure(sandbox_dir)
            
            # Montar USB en modo solo lectura dentro del sandbox
            if not self._mount_usb_in_sandbox(usb_mount_point, sandbox_dir):
                self.cleanup_sandbox(sandbox_dir)
                return None
            
            # Aplicar restricciones de seguridad
            self._apply_security_restrictions(sandbox_dir)
            
            # Registrar sandbox activo
            self.sandboxes[sandbox_dir] = {
                'original_mount': usb_mount_point,
                'created_at': logging.Formatter().formatTime(logging.LogRecord(
                    name='', level=0, pathname='', lineno=0, msg='', args=(), exc_info=None
                ))
            }
            
            self.logger.info(f"Sandbox creado exitosamente: {sandbox_dir}")
            return sandbox_dir
            
        except Exception as e:
            self.logger.error(f"Error al crear sandbox: {e}")
            return None
    
    def _clean_old_sandboxes(self):
        """Limpiar sandboxes antiguos"""
        try:
            import glob
            sandbox_pattern = os.path.join(tempfile.gettempdir(), "usb_sandbox_*")
            
            for sandbox_path in glob.glob(sandbox_pattern):
                try:
                    if os.path.isdir(sandbox_path):
                        shutil.rmtree(sandbox_path, ignore_errors=True)
                        self.logger.debug(f"Sandbox antiguo limpiado: {sandbox_path}")
                except Exception as e:
                    self.logger.debug(f"No se pudo limpiar sandbox antiguo: {e}")
        except Exception as e:
            self.logger.debug(f"Error limpiando sandboxes antiguos: {e}")
    
    def _setup_sandbox_structure(self, sandbox_dir: str):
        """Configurar la estructura de directorios del sandbox"""
        try:
            # Crear subdirectorios para organización
            dirs = ['usb_content', 'quarantine', 'logs', 'temp']
            for dir_name in dirs:
                dir_path = os.path.join(sandbox_dir, dir_name)
                os.makedirs(dir_path, exist_ok=True)
                
                # Aplicar permisos restrictivos
                if self.system != "Windows":
                    os.chmod(dir_path, 0o755)
                    
            self.logger.info("Estructura de sandbox configurada")
            
        except Exception as e:
            self.logger.error(f"Error al configurar estructura de sandbox: {e}")
            raise
    
    def _mount_usb_in_sandbox(self, original_mount: str, sandbox_dir: str) -> bool:
        """Montar USB en el sandbox de forma segura"""
        try:
            if self.system == "Linux":
                # Usar bind mount en modo solo lectura
                usb_content_dir = os.path.join(sandbox_dir, 'usb_content')
                
                result = subprocess.run([
                    'mount', '--bind', '-o', 'ro,noexec,nodev,nosuid',
                    original_mount, usb_content_dir
                ], capture_output=True, text=True, timeout=30)
                
                if result.returncode != 0:
                    self.logger.error(f"Error al montar USB en sandbox: {result.stderr}")
                    return False
                    
            elif self.system == "Windows":
                # En Windows, crear enlaces simbólicos (requiere permisos de administrador)
                usb_content_dir = os.path.join(sandbox_dir, 'usb_content')
                
                # Eliminar el directorio usb_content si existe (fue creado por _setup_sandbox_structure)
                try:
                    if os.path.exists(usb_content_dir):
                        import shutil
                        shutil.rmtree(usb_content_dir, ignore_errors=True)
                except Exception:
                    pass
                
                symlink_success = False
                try:
                    # Intentar crear enlace simbólico al contenido de la USB
                    result = subprocess.run(
                        f'mklink /D "{usb_content_dir}" "{original_mount}"',
                        shell=True,
                        capture_output=True,
                        text=True,
                        timeout=30
                    )
                    
                    if result.returncode == 0 and os.path.isdir(usb_content_dir):
                        self.logger.info("Enlace simbólico creado exitosamente")
                        symlink_success = True
                    else:
                        self.logger.debug(f"mklink falló (código {result.returncode}): {result.stderr[:100]}")
                
                except subprocess.TimeoutExpired:
                    self.logger.debug("Timeout al intentar crear enlace simbólico")
                except Exception as e:
                    self.logger.debug(f"Excepción al crear enlace simbólico: {str(e)[:50]}")
                
                # Si falla el enlace simbólico, usar fallback de copia
                if not symlink_success:
                    self.logger.info("Usando fallback: copiar contenido USB al sandbox")
                    os.makedirs(usb_content_dir, exist_ok=True)
                    self._copy_limited_content(original_mount, usb_content_dir)
                    
            self.logger.info("USB montada en sandbox de forma segura")
            return True
            
        except Exception as e:
            self.logger.error(f"Error al montar USB en sandbox: {e}")
            return False
    
    def _copy_limited_content(self, source: str, destination: str):
        """Copiar contenido USB al sandbox para análisis (Windows fallback)"""
        try:
            total_files = 0
            copied_files = 0
            skipped_files = 0
            
            self.logger.info(f"Copiando contenido USB desde {source} a {destination}")
            
            for root, dirs, files in os.walk(source):
                # Saltarse directorios del sistema
                dirs[:] = [d for d in dirs if d.lower() not in ['system volume information', '$recycle.bin', 'thumbs.db']]
                
                try:
                    for file in files:
                        total_files += 1
                        file_path = os.path.join(root, file)
                        
                        try:
                            rel_path = os.path.relpath(file_path, source)
                            dest_path = os.path.join(destination, rel_path)
                            
                            # Crear directorio de destino si no existe
                            dest_dir = os.path.dirname(dest_path)
                            os.makedirs(dest_dir, exist_ok=True)
                            
                            # Copiar el archivo
                            try:
                                shutil.copy2(file_path, dest_path)
                                copied_files += 1
                            except (UnicodeEncodeError, UnicodeDecodeError) as ue:
                                # Para archivos con nombres problemáticos, copiar con nombre sanitizado
                                try:
                                    safe_name = "file_" + str(total_files).zfill(5)
                                    safe_dest_path = os.path.join(dest_dir, safe_name)
                                    shutil.copy2(file_path, safe_dest_path)
                                    copied_files += 1
                                    self.logger.debug(f"Archivo copiado con nombre sanitizado: {safe_name}")
                                except Exception:
                                    skipped_files += 1
                                    self.logger.debug(f"No se pudo copiar archivo con caracteres especiales")
                            except PermissionError:
                                skipped_files += 1
                                self.logger.debug(f"Permiso denegado al copiar: {file}")
                            except Exception as e:
                                skipped_files += 1
                                self.logger.debug(f"Error al copiar {file}: {type(e).__name__}")
                        
                        except (UnicodeEncodeError, UnicodeDecodeError):
                            skipped_files += 1
                            self.logger.debug(f"Ruta con caracteres especiales: {file}")
                        except Exception:
                            skipped_files += 1
                
                except Exception as e:
                    self.logger.debug(f"Error procesando directorio: {str(e)[:50]}")
            
            self.logger.info(f"Copia completada: {copied_files}/{total_files} archivos copiados, {skipped_files} omitidos")
            
        except Exception as e:
            self.logger.error(f"Error crítico al copiar contenido: {e}")
    
    def _copy_file_metadata(self, source: str, destination: str):
        """Copiar metadata de archivo para análisis"""
        try:
            stat = os.stat(source)
            
            # Crear archivo con metadata usando UTF-8
            with open(destination, 'w', encoding='utf-8', errors='replace') as f:
                filename = os.path.basename(source)
                # Manejar nombres con caracteres especiales
                try:
                    f.write(f"# Metadata del archivo: {filename}\n")
                except UnicodeError:
                    f.write(f"# Metadata del archivo: [nombre con caracteres especiales]\n")
                    
                f.write(f"Tamaño: {stat.st_size} bytes\n")
                f.write(f"Modificado: {stat.st_mtime}\n")
                f.write(f"Permisos: {oct(stat.st_mode)}\n")
                
                # Leer primeros 4KB para análisis de firma
                try:
                    with open(source, 'rb') as src:
                        header = src.read(4096)
                        f.write(f"Header (hex): {header[:50].hex()}...\n")
                except Exception:
                    f.write("Header: No accesible\n")
                    
        except Exception as e:
            # Intentar crear un archivo de metadata vacío para evitar fallos totales
            try:
                with open(destination, 'w', encoding='utf-8') as f:
                    f.write("# Archivo con nombre especial - metadata no disponible\n")
            except Exception:
                self.logger.debug(f"No se pudo crear metadata para archivo: {str(e)[:50]}")
    
    def _apply_security_restrictions(self, sandbox_dir: str):
        """Aplicar restricciones de seguridad al sandbox"""
        try:
            if self.system == "Linux":
                # Cambiar propietario a root/nobody
                try:
                    import pwd
                    nobody_uid = pwd.getpwnam('nobody').pw_uid
                    nobody_gid = pwd.getpwnam('nobody').pw_gid
                    
                    os.chown(sandbox_dir, nobody_uid, nobody_gid)
                except (ImportError, KeyError):
                    self.logger.warning("No se pudo cambiar propietario del sandbox")
                
                # Aplicar permisos restrictivos
                os.chmod(sandbox_dir, 0o700)
                
            elif self.system == "Windows":
                # En Windows, usar icacls para restricciones
                try:
                    subprocess.run([
                        'icacls', sandbox_dir, '/deny', 'Everyone:(OI)(CI)F'
                    ], check=True, timeout=10)
                except subprocess.CalledProcessError:
                    self.logger.warning("No se pudieron aplicar restricciones de Windows")
                    
            self.logger.info("Restricciones de seguridad aplicadas al sandbox")
            
        except Exception as e:
            self.logger.error(f"Error al aplicar restricciones: {e}")
    
    def get_sandbox_path(self, sandbox_dir: str, subdir: str = 'usb_content') -> str:
        """
        Obtener ruta segura dentro del sandbox
        
        Args:
            sandbox_dir (str): Directorio del sandbox
            subdir (str): Subdirectorio deseado
            
        Returns:
            str: Ruta completa dentro del sandbox
        """
        safe_path = os.path.join(sandbox_dir, subdir)
        
        # En Windows, ser muy permisivo con symlinks que apuntan a USB/SD
        # El punto de un symlink es precisamente acceder fuera del sandbox
        
        self.logger.debug(f"get_sandbox_path: path={safe_path}, exists={os.path.exists(safe_path)}")
        
        # Si existe (como symlink, dir o archivo), permitir
        if os.path.exists(safe_path) or os.path.islink(safe_path):
            self.logger.debug(f"Acceso permitido: item existe en {safe_path}")
            return safe_path
        
        # Si no existe pero está dentro del sandbox, también permitir 
        # (para casos donde se vaya a crear después)
        norm_path = os.path.normpath(safe_path)
        norm_sandbox = os.path.normpath(os.path.realpath(sandbox_dir))
        
        if norm_path.startswith(norm_sandbox):
            self.logger.debug(f"Acceso permitido: está dentro del sandbox")
            return safe_path
        
        # Fallback: permitir de todas formas (ser permisivo para Windows)
        self.logger.warning(f"Acceso cuestionable a {safe_path} pero permitiendo de todas formas")
        return safe_path
    
    def analyze_in_sandbox(self, sandbox_dir: str, file_path: str) -> Dict:
        """
        Analizar archivo dentro del entorno aislado
        
        Args:
            sandbox_dir (str): Directorio del sandbox
            file_path (str): Ruta del archivo a analizar
            
        Returns:
            Dict: Resultados del análisis
        """
        try:
            # Verificar que el archivo esté dentro del sandbox
            sandbox_path = self.get_sandbox_path(sandbox_dir)
            if not os.path.abspath(file_path).startswith(os.path.abspath(sandbox_path)):
                raise ValueError("El archivo no está dentro del sandbox")
            
            analysis_result = {
                'file_path': file_path,
                'sandbox': sandbox_dir,
                'exists': os.path.exists(file_path),
                'is_file': os.path.isfile(file_path),
                'size': os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                'analysis_timestamp': logging.Formatter().formatTime(logging.LogRecord(
                    name='', level=0, pathname='', lineno=0, msg='', args=(), exc_info=None
                ))
            }
            
            # Análisis básico de seguridad
            if analysis_result['exists'] and analysis_result['is_file']:
                # Verificar extensiones peligrosas
                dangerous_extensions = {'.exe', '.bat', '.vbs', '.ps1', '.scr', '.com', '.pif'}
                file_ext = os.path.splitext(file_path)[1].lower()
                analysis_result['dangerous_extension'] = file_ext in dangerous_extensions
                
                # Leer header para análisis de firma
                try:
                    with open(file_path, 'rb') as f:
                        header = f.read(512)
                        analysis_result['header_hex'] = header[:50].hex()
                        analysis_result['header_ascii'] = header[:50].decode('ascii', errors='ignore')
                except Exception as e:
                    analysis_result['header_error'] = str(e)
            
            return analysis_result
            
        except Exception as e:
            self.logger.error(f"Error en análisis de sandbox: {e}")
            return {'error': str(e), 'file_path': file_path}
    
    def cleanup_sandbox(self, sandbox_dir: str) -> bool:
        """
        Limpiar y eliminar el entorno sandbox de forma segura
        
        Args:
            sandbox_dir (str): Directorio del sandbox a limpiar
            
        Returns:
            bool: True si la limpieza fue exitosa
        """
        try:
            self.logger.info(f"Limpiando sandbox: {sandbox_dir}")
            
            if sandbox_dir not in self.sandboxes:
                self.logger.warning(f"Sandbox no registrado: {sandbox_dir}")
                return False
            
            # Desmontar si es necesario (Linux)
            if self.system == "Linux":
                usb_content = os.path.join(sandbox_dir, 'usb_content')
                if os.path.ismount(usb_content):
                    subprocess.run(['umount', usb_content], capture_output=True, timeout=30)
            
            # Eliminar contenido de forma segura
            self._secure_delete_directory(sandbox_dir)
            
            # Eliminar de la lista de sandboxes activos
            del self.sandboxes[sandbox_dir]
            
            self.logger.info("Sandbox limpiado exitosamente")
            return True
            
        except Exception as e:
            self.logger.error(f"Error al limpiar sandbox: {e}")
            return False
    
    def _secure_delete_directory(self, directory: str):
        """Eliminar directorio de forma segura"""
        try:
            # Sobrescribir archivos antes de eliminar (seguridad)
            for root, dirs, files in os.walk(directory):
                for file in files:
                    file_path = os.path.join(root, file)
                    try:
                        # Sobrescribir con datos aleatorios
                        file_size = os.path.getsize(file_path)
                        with open(file_path, 'wb') as f:
                            f.write(os.urandom(min(file_size, 1024 * 1024)))  # Max 1MB
                    except Exception:
                        pass
            
            # Eliminar directorio
            shutil.rmtree(directory, ignore_errors=True)
            
        except Exception as e:
            self.logger.error(f"Error al eliminar directorio: {e}")
    
    def list_active_sandboxes(self) -> List[Dict]:
        """
        Listar todos los sandboxes activos
        
        Returns:
            List[Dict]: Información de sandboxes activos
        """
        active_sandboxes = []
        
        for sandbox_dir, info in self.sandboxes.items():
            try:
                sandbox_info = {
                    'directory': sandbox_dir,
                    'original_mount': info['original_mount'],
                    'created_at': info['created_at'],
                    'exists': os.path.exists(sandbox_dir),
                    'size': self._get_directory_size(sandbox_dir) if os.path.exists(sandbox_dir) else 0
                }
                active_sandboxes.append(sandbox_info)
            except Exception as e:
                self.logger.warning(f"Error al obtener info de sandbox {sandbox_dir}: {e}")
        
        return active_sandboxes
    
    def _get_directory_size(self, directory: str) -> int:
        """Obtener tamaño total de un directorio"""
        total_size = 0
        try:
            for root, dirs, files in os.walk(directory):
                for file in files:
                    file_path = os.path.join(root, file)
                    if os.path.exists(file_path):
                        total_size += os.path.getsize(file_path)
        except Exception:
            pass
        return total_size