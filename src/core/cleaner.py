"""
Cleaner Module
Limpieza de malware y restauración de archivos en dispositivos USB
"""

import os
import shutil
import logging
import tempfile
from pathlib import Path
from typing import Dict, List, Optional
import subprocess
import platform


class Cleaner:
    """Módulo de limpieza para eliminar malware y restaurar archivos"""
    
    def __init__(self, quarantine_dir: str = "quarantine"):
        self.logger = logging.getLogger(__name__)
        self.quarantine_dir = Path(quarantine_dir)
        self.system = platform.system()
        
        # Crear directorio de cuarentena
        self.quarantine_dir.mkdir(exist_ok=True)
        
        # Tipos de amenazas que se pueden limpiar automáticamente
        self.auto_cleanable_threats = {
            'malicious_autorun',
            'fake_shortcuts',
            'malicious_hidden_file',
            'double_extension',
            'dangerous_extension'
        }
        
        # Archivos que deben ser restaurados (ocultos por malware)
        self.restorable_files = [
            'desktop.ini',
            'folder.htt',
            'autorun.inf'  # El original, no el malicioso
        ]
    
    def clean_device(self, scan_results: Dict, backup_before_clean: bool = True) -> Dict:
        """
        Limpiar dispositivo basado en resultados del escaneo
        
        Args:
            scan_results (Dict): Resultados del escaneo de malware
            backup_before_clean (bool): Si debe crear backup antes de limpiar
            
        Returns:
            Dict: Resultados de la limpieza
        """
        cleaning_result = {
            'cleaning_timestamp': logging.Formatter().formatTime(logging.LogRecord(
                name='', level=0, pathname='', lineno=0, msg='', args=(), exc_info=None
            )),
            'files_cleaned': [],
            'files_quarantined': [],
            'files_restored': [],
            'errors': [],
            'summary': {}
        }
        
        try:
            infected_files = scan_results.get('infected_files', [])
            
            if not infected_files:
                self.logger.info("No se encontraron archivos infectados para limpiar")
                return cleaning_result
            
            self.logger.info(f"Iniciando limpieza de {len(infected_files)} archivos infectados")
            
            # Crear backup si se solicita
            if backup_before_clean:
                backup_result = self._create_backup(scan_results)
                cleaning_result['backup_created'] = backup_result
            
            # Procesar cada archivo infectado
            for file_result in infected_files:
                try:
                    file_cleaning = self._clean_file(file_result)
                    cleaning_result['files_cleaned'].append(file_cleaning)
                    
                    if file_cleaning.get('quarantined'):
                        cleaning_result['files_quarantined'].append(file_cleaning)
                    
                    if file_cleaning.get('restored'):
                        cleaning_result['files_restored'].append(file_cleaning)
                        
                except Exception as e:
                    error_msg = f"Error al limpiar {file_result.get('file_path', 'archivo_desconocido')}: {e}"
                    self.logger.error(error_msg)
                    cleaning_result['errors'].append(error_msg)
            
            # Restaurar archivos ocultos legítimos
            restored_hidden = self._restore_hidden_files(scan_results.get('directory_path', ''))
            cleaning_result['files_restored'].extend(restored_hidden)
            
            # Generar resumen
            cleaning_result['summary'] = {
                'total_files_cleaned': len(cleaning_result['files_cleaned']),
                'files_quarantined': len(cleaning_result['files_quarantined']),
                'files_restored': len(cleaning_result['files_restored']),
                'errors_count': len(cleaning_result['errors']),
                'auto_cleanable': len([f for f in cleaning_result['files_cleaned'] 
                                     if f.get('auto_cleanable', False)])
            }
            
            self.logger.info(f"Limpieza completada. Archivos procesados: {cleaning_result['summary']['total_files_cleaned']}")
            
        except Exception as e:
            self.logger.error(f"Error general en limpieza: {e}")
            cleaning_result['errors'].append(f"Error general: {e}")
        
        return cleaning_result
    
    def _clean_file(self, file_result: Dict) -> Dict:
        """
        Limpiar un archivo individual
        
        Args:
            file_result (Dict): Resultado del escaneo del archivo
            
        Returns:
            Dict: Resultado de la limpieza
        """
        file_path = file_result['file_path']
        threats = file_result.get('threats_found', [])
        
        cleaning_info = {
            'file_path': file_path,
            'original_threats': threats,
            'action_taken': 'none',
            'quarantined': False,
            'restored': False,
            'auto_cleanable': False,
            'errors': []
        }
        
        try:
            if not os.path.exists(file_path):
                cleaning_info['errors'].append('Archivo no encontrado')
                return cleaning_info
            
            # Determinar si es auto-limpiable
            threat_types = {threat['type'] for threat in threats}
            auto_cleanable = threat_types.issubset(self.auto_cleanable_threats)
            cleaning_info['auto_cleanable'] = auto_cleanable
            
            if auto_cleanable:
                # Intentar limpieza automática
                action = self._perform_automatic_cleaning(file_path, threats)
                cleaning_info['action_taken'] = action['action']
                cleaning_info['quarantined'] = action.get('quarantined', False)
                cleaning_info['restored'] = action.get('restored', False)
            else:
                # Requiere cuarentena
                quarantine_result = self._quarantine_file(file_path)
                cleaning_info['action_taken'] = 'quarantine'
                cleaning_info['quarantined'] = quarantine_result['success']
                if not quarantine_result['success']:
                    cleaning_info['errors'].append(quarantine_result['error'])
            
            # Intentar restaurar archivos relacionados
            if 'malicious_autorun' in threat_types:
                restored = self._restore_original_autorun(os.path.dirname(file_path))
                if restored:
                    cleaning_info['restored'] = True
                    cleaning_info['restored_files'] = restored
            
        except Exception as e:
            error_msg = f"Error al limpiar archivo: {e}"
            self.logger.error(error_msg)
            cleaning_info['errors'].append(error_msg)
        
        return cleaning_info
    
    def _perform_automatic_cleaning(self, file_path: str, threats: List[Dict]) -> Dict:
        """Realizar limpieza automática basada en tipos de amenazas"""
        action = {'action': 'none', 'quarantined': False, 'restored': False}
        
        try:
            file_name = os.path.basename(file_path).lower()
            
            # Limpiar autorun.inf malicioso
            if file_name == 'autorun.inf':
                return self._clean_autorun_file(file_path)
            
            # Limpiar accesos directos falsos
            elif file_path.endswith('.lnk'):
                return self._clean_shortcut_file(file_path)
            
            # Limpiar archivos con doble extensión
            elif self._has_double_extension(file_path):
                return self._clean_double_extension(file_path)
            
            # Por defecto, cuarentena
            else:
                quarantine_result = self._quarantine_file(file_path)
                action['action'] = 'quarantine'
                action['quarantined'] = quarantine_result['success']
                if not quarantine_result['success']:
                    action['error'] = quarantine_result['error']
            
        except Exception as e:
            self.logger.error(f"Error en limpieza automática: {e}")
            action['action'] = 'error'
            action['error'] = str(e)
        
        return action
    
    def _clean_autorun_file(self, file_path: str) -> Dict:
        """Limpiar archivo autorun.inf malicioso"""
        action = {'action': 'clean_autorun', 'quarantined': False, 'restored': False}
        
        try:
            # Leer contenido original
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                original_content = f.read()
            
            # Crear versión limpia
            clean_lines = []
            malicious_lines = []
            
            for line in original_content.split('\n'):
                line_lower = line.lower().strip()
                
                # Verificar si la línea es maliciosa
                if any(indicator in line_lower for indicator in ['shell=', 'open=', 'icon=']) and '.exe' in line_lower:
                    malicious_lines.append(line)
                else:
                    clean_lines.append(line)
            
            if malicious_lines:
                # Crear backup del original
                quarantine_result = self._quarantine_file(file_path)
                action['quarantined'] = quarantine_result['success']
                
                if quarantine_result['success']:
                    # Escribir versión limpia
                    clean_content = '\n'.join(clean_lines)
                    with open(file_path, 'w', encoding='utf-8') as f:
                        f.write(clean_content)
                    
                    action['action'] = 'cleaned_autorun'
                    action['malicious_lines_removed'] = len(malicious_lines)
                else:
                    action['error'] = quarantine_result['error']
            
        except Exception as e:
            self.logger.error(f"Error al limpiar autorun.inf: {e}")
            action['action'] = 'error'
            action['error'] = str(e)
        
        return action
    
    def _clean_shortcut_file(self, file_path: str) -> Dict:
        """Limpiar archivo de acceso directo malicioso"""
        action = {'action': 'quarantine_shortcut', 'quarantined': False}
        
        try:
            # Los archivos .lnk maliciosos generalmente deben ser eliminados
            quarantine_result = self._quarantine_file(file_path)
            action['quarantined'] = quarantine_result['success']
            
            if quarantine_result['success']:
                action['action'] = 'quarantined_shortcut'
            else:
                action['error'] = quarantine_result['error']
        
        except Exception as e:
            self.logger.error(f"Error al limpiar acceso directo: {e}")
            action['action'] = 'error'
            action['error'] = str(e)
        
        return action
    
    def _clean_double_extension(self, file_path: str) -> Dict:
        """Limpiar archivo con doble extensión"""
        action = {'action': 'rename_double_extension', 'quarantined': False, 'restored': False}
        
        try:
            # Renombrar para quitar la extensión oculta
            dir_name = os.path.dirname(file_path)
            base_name = os.path.basename(file_path)
            
            # Quitar la primera extensión (la de ocultación)
            parts = base_name.split('.')
            if len(parts) > 2:
                new_name = '.'.join(parts[1:])  # Quitar la primera extensión
                new_path = os.path.join(dir_name, new_name)
                
                # Verificar que no exista ya
                if not os.path.exists(new_path):
                    shutil.move(file_path, new_path)
                    action['action'] = 'renamed_double_extension'
                    action['new_path'] = new_path
                    action['old_path'] = file_path
                else:
                    # Si ya existe, cuarentena
                    quarantine_result = self._quarantine_file(file_path)
                    action['action'] = 'quarantine_duplicate'
                    action['quarantined'] = quarantine_result['success']
        
        except Exception as e:
            self.logger.error(f"Error al limpiar doble extensión: {e}")
            action['action'] = 'error'
            action['error'] = str(e)
        
        return action
    
    def _quarantine_file(self, file_path: str) -> Dict:
        """Poner archivo en cuarentena con reintentos"""
        result = {'success': False, 'quarantine_path': None, 'error': None}
        
        try:
            if not os.path.exists(file_path):
                result['error'] = 'Archivo no encontrado'
                return result
            
            # Crear subdirectorio de cuarentena basado en fecha
            from datetime import datetime
            date_str = datetime.now().strftime("%Y%m%d_%H%M%S")
            quarantine_subdir = self.quarantine_dir / date_str
            quarantine_subdir.mkdir(exist_ok=True, parents=True)
            
            # Generar nombre único para archivo en cuarentena
            file_name = os.path.basename(file_path)
            quarantine_name = f"{date_str}_{file_name}"
            quarantine_path = quarantine_subdir / quarantine_name
            
            # Intentar copiar a cuarentena con reintentos
            max_retries = 3
            last_error = None
            for attempt in range(max_retries):
                try:
                    if os.path.isdir(file_path):
                        if quarantine_path.exists():
                            shutil.rmtree(quarantine_path)
                        shutil.copytree(file_path, quarantine_path, ignore_errors=True)
                    else:
                        # Intentar cambiar permisos si falla
                        try:
                            os.chmod(file_path, 0o644)
                        except Exception:
                            pass
                        shutil.copy2(file_path, quarantine_path, follow_symlinks=False)
                    
                    result['success'] = True
                    result['quarantine_path'] = str(quarantine_path)
                    break
                except (PermissionError, OSError) as e:
                    last_error = str(e)
                    if attempt < max_retries - 1:
                        import time
                        time.sleep(0.5)  # Esperar antes de reintentar
                    continue
            
            if not result['success'] and last_error:
                result['error'] = f"No se pudo poner en cuarentena (permisos): {last_error}"
                self.logger.warning(f"Cuarentena fallida para {file_path}: {last_error}")
                return result
            
            # Crear metadata de cuarentena
            if result['success']:
                try:
                    metadata = {
                        'original_path': file_path,
                        'quarantine_time': datetime.now().isoformat(),
                        'file_size': os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                        'quarantine_reason': 'malware_detection'
                    }
                    
                    metadata_path = quarantine_path.with_suffix(quarantine_path.suffix + '.metadata')
                    with open(metadata_path, 'w') as f:
                        import json
                        json.dump(metadata, f, indent=2)
                except Exception as e:
                    self.logger.warning(f"Error creando metadata: {e}")
            
            # Eliminar archivo original (solo si la copia fue exitosa)
            if os.path.exists(quarantine_path):
                if os.path.isdir(file_path):
                    shutil.rmtree(file_path)
                else:
                    os.remove(file_path)
                
                result['success'] = True
                result['quarantine_path'] = str(quarantine_path)
                result['metadata_path'] = str(metadata_path)
                
                self.logger.info(f"Archivo puesto en cuarentena: {file_path} -> {quarantine_path}")
            
        except Exception as e:
            self.logger.error(f"Error al poner en cuarentena {file_path}: {e}")
            result['error'] = str(e)
        
        return result
    
    def _restore_original_autorun(self, directory_path: str) -> List[str]:
        """Restaurar autorun.inf original si existe"""
        restored_files = []
        
        try:
            autorun_path = os.path.join(directory_path, 'autorun.inf')
            
            # Si no existe autorun.inf, crear uno básico seguro
            if not os.path.exists(autorun_path):
                safe_autorun = "[autorun]\n; Archivo autorun.inf seguro\n; Creado por USB Malware Cleaner\n"
                
                with open(autorun_path, 'w', encoding='utf-8') as f:
                    f.write(safe_autorun)
                
                restored_files.append(autorun_path)
                self.logger.info(f"autorun.inf seguro creado: {autorun_path}")
            
        except Exception as e:
            self.logger.error(f"Error al restaurar autorun.inf: {e}")
        
        return restored_files
    
    def _restore_hidden_files(self, directory_path: str) -> List[Dict]:
        """Restaurar archivos ocultos legítimos"""
        restored_files = []
        
        try:
            # Buscar archivos ocultos que deberían ser visibles
            for root, dirs, files in os.walk(directory_path):
                for file in files:
                    file_path = os.path.join(root, file)
                    
                    if self._is_hidden_file(file_path):
                        # Verificar si es un archivo que debería ser visible
                        if self._should_be_visible(file):
                            if self._unhide_file(file_path):
                                restored_files.append({
                                    'file_path': file_path,
                                    'action': 'unhidden',
                                    'reason': 'archivo legítimo oculto por malware'
                                })
        
        except Exception as e:
            self.logger.error(f"Error al restaurar archivos ocultos: {e}")
        
        return restored_files
    
    def _should_be_visible(self, filename: str) -> bool:
        """Determinar si un archivo debería ser visible"""
        # Lista de archivos que normalmente no deberían estar ocultos
        visible_files = {
            'desktop.ini', 'folder.htt', 'autorun.inf',
            'readme.txt', 'manual.pdf', 'document.doc'
        }
        
        filename_lower = filename.lower()
        
        # Archivos que no deben estar ocultos
        if filename_lower in visible_files:
            return True
        
        # Archivos con extensiones comunes que no deben estar ocultos
        common_extensions = {'.txt', '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.jpg', '.png'}
        if any(filename_lower.endswith(ext) for ext in common_extensions):
            return True
        
        return False
    
    def _unhide_file(self, file_path: str) -> bool:
        """Hacer visible un archivo oculto"""
        try:
            if self.system == "Windows":
                # Usar attrib para quitar atributo de oculto
                result = subprocess.run(['attrib', '-h', file_path], capture_output=True, text=True)
                return result.returncode == 0
            else:
                # En Unix, quitar el punto inicial si existe
                dir_name = os.path.dirname(file_path)
                base_name = os.path.basename(file_path)
                
                if base_name.startswith('.'):
                    new_name = base_name[1:]
                    new_path = os.path.join(dir_name, new_name)
                    
                    if not os.path.exists(new_path):
                        shutil.move(file_path, new_path)
                        return True
            
            return False
            
        except Exception as e:
            self.logger.error(f"Error al hacer visible {file_path}: {e}")
            return False
    
    def _is_hidden_file(self, file_path: str) -> bool:
        """Verificar si un archivo está oculto"""
        try:
            if self.system == "Windows":
                import ctypes
                attrs = ctypes.windll.kernel32.GetFileAttributesW(file_path)
                return attrs != -1 and attrs & 2  # FILE_ATTRIBUTE_HIDDEN
            else:
                return os.path.basename(file_path).startswith('.')
        except Exception:
            return False
    
    def _has_double_extension(self, file_path: str) -> bool:
        """Verificar si el archivo tiene doble extensión"""
        try:
            file_name = os.path.basename(file_path)
            parts = file_name.split('.')
            return len(parts) > 2
        except Exception:
            return False
    
    def _create_backup(self, scan_results: Dict) -> Dict:
        """Crear backup del estado antes de limpiar"""
        backup_result = {'success': False, 'backup_path': None}
        
        try:
            directory_path = scan_results.get('directory_path', '')
            if not directory_path or not os.path.exists(directory_path):
                backup_result['error'] = 'Directorio no válido para backup'
                return backup_result
            
            # Crear directorio de backup
            from datetime import datetime
            backup_name = f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            backup_path = self.quarantine_dir / backup_name
            
            # Copiar estructura del directorio
            shutil.copytree(directory_path, backup_path, dirs_exist_ok=True)
            
            backup_result['success'] = True
            backup_result['backup_path'] = str(backup_path)
            backup_result['backup_size'] = sum(f.stat().st_size for f in Path(backup_path).rglob('*') if f.is_file())
            
            self.logger.info(f"Backup creado: {backup_path}")
            
        except Exception as e:
            self.logger.error(f"Error al crear backup: {e}")
            backup_result['error'] = str(e)
        
        return backup_result
    
    def restore_from_quarantine(self, quarantine_path: str, restore_path: Optional[str] = None) -> Dict:
        """
        Restaurar archivo desde cuarentena
        
        Args:
            quarantine_path (str): Ruta del archivo en cuarentena
            restore_path (Optional[str]): Ruta de restauración (opcional)
            
        Returns:
            Dict: Resultado de la restauración
        """
        result = {'success': False, 'restored_path': None}
        
        try:
            if not os.path.exists(quarantine_path):
                result['error'] = 'Archivo de cuarentena no encontrado'
                return result
            
            # Leer metadata si existe
            metadata_path = quarantine_path + '.metadata'
            original_path = restore_path
            
            if os.path.exists(metadata_path):
                with open(metadata_path, 'r') as f:
                    import json
                    metadata = json.load(f)
                    original_path = metadata.get('original_path')
            
            # Determinar ruta de restauración
            if not restore_path and original_path:
                restore_path = original_path
            elif not restore_path:
                result['error'] = 'Ruta de restauración no especificada'
                return result
            
            # Verificar que no exista ya
            if os.path.exists(restore_path):
                result['error'] = 'El archivo ya existe en la ruta de destino'
                return result
            
            # Restaurar archivo
            if os.path.isdir(quarantine_path):
                shutil.copytree(quarantine_path, restore_path)
            else:
                shutil.copy2(quarantine_path, restore_path)
            
            result['success'] = True
            result['restored_path'] = restore_path
            
            self.logger.info(f"Archivo restaurado desde cuarentena: {quarantine_path} -> {restore_path}")
            
        except Exception as e:
            self.logger.error(f"Error al restaurar desde cuarentena: {e}")
            result['error'] = str(e)
        
        return result