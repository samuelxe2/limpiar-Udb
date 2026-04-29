"""
Configuration Module
Gestión de configuración para USB Malware Cleaner
"""

import json
import os
from pathlib import Path
from typing import Dict, Any, Optional, List


class Config:
    """Clase de configuración para el sistema"""
    
    def __init__(self, config_file: str = "config.json"):
        self.config_file = Path(config_file)
        self.default_config = self._get_default_config()
        self.config = self._load_config()
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Obtener configuración por defecto"""
        return {
            "logging": {
                "level": "INFO",
                "max_file_size_mb": 10,
                "backup_count": 5,
                "log_dir": "logs"
            },
            "engines": {
                "clamav": {
                    "enabled": False,
                    "path": "",
                    "use_clamd": False,
                    "extra_args": []
                },
                "defender": {
                    "enabled": False
                },
                "yara": {
                    "enabled": False,
                    "rules_dir": "rules"
                },
                "virustotal": {
                    "enabled": False,
                    "api_key": "",
                    "rate_limit_per_minute": 60,
                    "cache_ttl_hours": 24
                }
            },
            "security": {
                "sandbox_enabled": True,
                "read_only_mount": True,
                "quarantine_enabled": True,
                "auto_clean_low_risk": True,
                "require_confirmation_high_risk": True
            },
            "scanning": {
                "max_file_size_mb": 50,
                "scan_hidden_files": True,
                "scan_system_files": False,
                "heuristic_analysis": True,
                "signature_check": True,
                "hash_check": True
            },
            "usb_detection": {
                "auto_detect": True,
                "scan_on_connect": False,
                "safe_mount_options": ["ro", "noexec", "nodev", "nosuid"]
            },
            "reporting": {
                "generate_json": True,
                "generate_text": True,
                "generate_pdf": False,
                "reports_dir": "reports",
                "keep_reports_days": 30
            },
            "quarantine": {
                "quarantine_dir": "quarantine",
                "max_quarantine_size_mb": 1000,
                "auto_delete_days": 90
            },
            "notifications": {
                "show_progress": True,
                "sound_alerts": False,
                "desktop_notifications": True
            },
            "performance": {
                "max_threads": 4,
                "scan_timeout_seconds": 300,
                "memory_limit_mb": 500
            }
        }
    
    def get_engines_config(self) -> Dict[str, Any]:
        """Obtener configuración de motores antivirus"""
        return {
            'clamav': {
                'enabled': self.get('engines.clamav.enabled', False),
                'path': self.get('engines.clamav.path', ''),
                'use_clamd': self.get('engines.clamav.use_clamd', False),
                'extra_args': self.get('engines.clamav.extra_args', [])
            },
            'defender': {
                'enabled': self.get('engines.defender.enabled', False)
            },
            'yara': {
                'enabled': self.get('engines.yara.enabled', False),
                'rules_dir': self.get('engines.yara.rules_dir', 'rules')
            },
            'virustotal': {
                'enabled': self.get('engines.virustotal.enabled', False),
                'api_key': self.get('engines.virustotal.api_key', ''),
                'rate_limit_per_minute': self.get('engines.virustotal.rate_limit_per_minute', 60),
                'cache_ttl_hours': self.get('engines.virustotal.cache_ttl_hours', 24)
            }
        }
    
    def _load_config(self) -> Dict[str, Any]:
        """Cargar configuración desde archivo"""
        try:
            if self.config_file.exists():
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    user_config = json.load(f)
                
                # Mezclar con configuración por defecto
                return self._merge_config(self.default_config, user_config)
            else:
                # Crear archivo de configuración con valores por defecto
                self._save_config(self.default_config)
                return self.default_config.copy()
                
        except (json.JSONDecodeError, IOError) as e:
            print(f"Error al cargar configuración: {e}. Usando configuración por defecto.")
            return self.default_config.copy()
    
    def _merge_config(self, default: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
        """Mezclar configuración por defecto con configuración del usuario"""
        result = default.copy()
        
        for key, value in user.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._merge_config(result[key], value)
            else:
                result[key] = value
        
        return result
    
    def _save_config(self, config: Dict[str, Any]):
        """Guardar configuración en archivo"""
        try:
            with open(self.config_file, 'w', encoding='utf-8') as f:
                json.dump(config, f, indent=4, ensure_ascii=False)
        except IOError as e:
            print(f"Error al guardar configuración: {e}")
    
    def get(self, key_path: str, default: Any = None) -> Any:
        """
        Obtener valor de configuración usando notación de puntos
        
        Args:
            key_path (str): Ruta de la clave (ej: "logging.level")
            default (Any): Valor por defecto si no se encuentra
            
        Returns:
            Any: Valor de configuración
        """
        keys = key_path.split('.')
        value = self.config
        
        try:
            for key in keys:
                value = value[key]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key_path: str, value: Any):
        """
        Establecer valor de configuración usando notación de puntos
        
        Args:
            key_path (str): Ruta de la clave (ej: "logging.level")
            value (Any): Valor a establecer
        """
        keys = key_path.split('.')
        config = self.config
        
        # Navegar hasta el penúltimo nivel
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        
        # Establecer el valor
        config[keys[-1]] = value
        
        # Guardar cambios
        self._save_config(self.config)
    
    def get_logging_config(self) -> Dict[str, Any]:
        """Obtener configuración de logging"""
        return {
            'level': self.get('logging.level', 'INFO'),
            'max_file_size_mb': self.get('logging.max_file_size_mb', 10),
            'backup_count': self.get('logging.backup_count', 5),
            'log_dir': self.get('logging.log_dir', 'logs')
        }
    
    def get_security_config(self) -> Dict[str, Any]:
        """Obtener configuración de seguridad"""
        return {
            'sandbox_enabled': self.get('security.sandbox_enabled', True),
            'read_only_mount': self.get('security.read_only_mount', True),
            'quarantine_enabled': self.get('security.quarantine_enabled', True),
            'auto_clean_low_risk': self.get('security.auto_clean_low_risk', True),
            'require_confirmation_high_risk': self.get('security.require_confirmation_high_risk', True)
        }
    
    def get_scanning_config(self) -> Dict[str, Any]:
        """Obtener configuración de escaneo"""
        return {
            'max_file_size_mb': self.get('scanning.max_file_size_mb', 50),
            'scan_hidden_files': self.get('scanning.scan_hidden_files', True),
            'scan_system_files': self.get('scanning.scan_system_files', False),
            'heuristic_analysis': self.get('scanning.heuristic_analysis', True),
            'signature_check': self.get('scanning.signature_check', True),
            'hash_check': self.get('scanning.hash_check', True)
        }
    
    def get_usb_detection_config(self) -> Dict[str, Any]:
        """Obtener configuración de detección USB"""
        return {
            'auto_detect': self.get('usb_detection.auto_detect', True),
            'scan_on_connect': self.get('usb_detection.scan_on_connect', False),
            'safe_mount_options': self.get('usb_detection.safe_mount_options', ['ro', 'noexec', 'nodev', 'nosuid'])
        }
    
    def get_reporting_config(self) -> Dict[str, Any]:
        """Obtener configuración de reportes"""
        return {
            'generate_json': self.get('reporting.generate_json', True),
            'generate_text': self.get('reporting.generate_text', True),
            'generate_pdf': self.get('reporting.generate_pdf', False),
            'reports_dir': self.get('reporting.reports_dir', 'reports'),
            'keep_reports_days': self.get('reporting.keep_reports_days', 30)
        }
    
    def get_quarantine_config(self) -> Dict[str, Any]:
        """Obtener configuración de cuarentena"""
        return {
            'quarantine_dir': self.get('quarantine.quarantine_dir', 'quarantine'),
            'max_quarantine_size_mb': self.get('quarantine.max_quarantine_size_mb', 1000),
            'auto_delete_days': self.get('quarantine.auto_delete_days', 90)
        }
    
    def get_performance_config(self) -> Dict[str, Any]:
        """Obtener configuración de rendimiento"""
        return {
            'max_threads': self.get('performance.max_threads', 4),
            'scan_timeout_seconds': self.get('performance.scan_timeout_seconds', 300),
            'memory_limit_mb': self.get('performance.memory_limit_mb', 500)
        }
    
    def reset_to_defaults(self):
        """Restablecer configuración a valores por defecto"""
        self.config = self.default_config.copy()
        self._save_config(self.config)
    
    def validate_config(self) -> List[str]:
        """
        Validar la configuración actual
        
        Returns:
            List[str]: Lista de errores de validación
        """
        errors = []
        
        # Validar niveles de logging
        valid_log_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        log_level = self.get('logging.level', '').upper()
        if log_level not in valid_log_levels:
            errors.append(f"Nivel de logging inválido: {log_level}")
        
        # Validar rutas
        directories_to_check = [
            self.get('logging.log_dir'),
            self.get('reporting.reports_dir'),
            self.get('quarantine.quarantine_dir')
        ]
        
        for directory in directories_to_check:
            if directory and not os.path.isabs(directory):
                errors.append(f"La ruta debe ser absoluta: {directory}")
        
        # Validar valores numéricos
        numeric_checks = [
            ('logging.max_file_size_mb', 1, 1000),
            ('scanning.max_file_size_mb', 1, 1000),
            ('performance.max_threads', 1, 32),
            ('performance.scan_timeout_seconds', 10, 3600),
            ('performance.memory_limit_mb', 100, 10000)
        ]
        
        for config_path, min_val, max_val in numeric_checks:
            value = self.get(config_path)
            if not isinstance(value, (int, float)) or value < min_val or value > max_val:
                errors.append(f"Valor inválido para {config_path}: {value} (debe estar entre {min_val} y {max_val})")
        
        return errors
    
    def export_config(self, export_path: str):
        """
        Exportar configuración a archivo
        
        Args:
            export_path (str): Ruta donde exportar la configuración
        """
        try:
            export_file = Path(export_path)
            with open(export_file, 'w', encoding='utf-8') as f:
                json.dump(self.config, f, indent=4, ensure_ascii=False)
        except IOError as e:
            raise Exception(f"Error al exportar configuración: {e}")
    
    def import_config(self, import_path: str):
        """
        Importar configuración desde archivo
        
        Args:
            import_path (str): Ruta del archivo a importar
        """
        try:
            import_file = Path(import_path)
            with open(import_file, 'r', encoding='utf-8') as f:
                imported_config = json.load(f)
            
            # Validar configuración importada
            self.config = self._merge_config(self.default_config, imported_config)
            self._save_config(self.config)
            
            # Validar configuración resultante
            errors = self.validate_config()
            if errors:
                raise Exception(f"Configuración inválida: {'; '.join(errors)}")
                
        except (json.JSONDecodeError, IOError) as e:
            raise Exception(f"Error al importar configuración: {e}")
    
    def __str__(self) -> str:
        """Representación string de la configuración"""
        return json.dumps(self.config, indent=2, ensure_ascii=False)
    
    def __repr__(self) -> str:
        """Representación de la configuración"""
        return f"Config(config_file='{self.config_file}')"
