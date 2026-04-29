"""
Logger Module
Configuración de logging para el sistema USB Malware Cleaner
"""

import logging
import logging.handlers
import os
from pathlib import Path
from datetime import datetime


def setup_logging(log_level: str = "INFO", log_dir: str = "logs", max_log_size: int = 10 * 1024 * 1024, 
                 backup_count: int = 5) -> logging.Logger:
    """
    Configurar el sistema de logging
    
    Args:
        log_level (str): Nivel de logging (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_dir (str): Directorio para guardar archivos de log
        max_log_size (int): Tamaño máximo del archivo de log antes de rotar (bytes)
        backup_count (int): Número de archivos de backup a mantener
        
    Returns:
        logging.Logger: Logger configurado
    """
    
    # Crear directorio de logs si no existe
    log_path = Path(log_dir)
    log_path.mkdir(exist_ok=True)
    
    # Configurar nivel de logging
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)
    
    # Crear logger principal
    logger = logging.getLogger('usb_malware_cleaner')
    logger.setLevel(numeric_level)
    
    # Limpiar handlers existentes
    logger.handlers.clear()
    
    # Formato de log detallado
    detailed_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Formato de log simple para consola
    simple_formatter = logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%H:%M:%S'
    )
    
    # Handler para archivo con rotación
    log_filename = log_path / f"usb_cleaner_{datetime.now().strftime('%Y%m%d')}.log"
    file_handler = logging.handlers.RotatingFileHandler(
        log_filename,
        maxBytes=max_log_size,
        backupCount=backup_count,
        encoding='utf-8'
    )
    file_handler.setLevel(numeric_level)
    file_handler.setFormatter(detailed_formatter)
    
    # Handler para consola
    console_handler = logging.StreamHandler()
    console_handler.setLevel(numeric_level)
    console_handler.setFormatter(simple_formatter)
    
    # Handler para errores críticos (archivo separado)
    error_log_filename = log_path / f"usb_cleaner_errors_{datetime.now().strftime('%Y%m%d')}.log"
    error_handler = logging.handlers.RotatingFileHandler(
        error_log_filename,
        maxBytes=max_log_size // 2,  # Archivo de errores más pequeño
        backupCount=backup_count,
        encoding='utf-8'
    )
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(detailed_formatter)
    
    # Agregar handlers al logger
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    logger.addHandler(error_handler)
    
    # Prevenir propagación a loggers padre
    logger.propagate = False
    
    # Log inicial
    logger.info("Sistema de logging inicializado")
    logger.info(f"Nivel de logging: {log_level}")
    logger.info(f"Archivo de log principal: {log_filename}")
    logger.info(f"Archivo de log de errores: {error_log_filename}")
    
    return logger


def get_logger(name: str = None) -> logging.Logger:
    """
    Obtener un logger configurado
    
    Args:
        name (str): Nombre del logger. Si es None, usa el logger principal
        
    Returns:
        logging.Logger: Logger configurado
    """
    if name is None:
        return logging.getLogger('usb_malware_cleaner')
    else:
        # Crear logger hijo del principal
        return logging.getLogger(f'usb_malware_cleaner.{name}')


def log_security_event(event_type: str, details: dict, severity: str = "INFO"):
    """
    Registrar evento de seguridad
    
    Args:
        event_type (str): Tipo de evento de seguridad
        details (dict): Detalles del evento
        severity (str): Nivel de severidad (INFO, WARNING, ERROR, CRITICAL)
    """
    logger = get_logger('security')
    
    # Crear mensaje de seguridad
    security_message = f"SECURITY_EVENT[{event_type}]: {json.dumps(details, default=str)}"
    
    # Log según severidad
    if severity.upper() == "CRITICAL":
        logger.critical(security_message)
    elif severity.upper() == "ERROR":
        logger.error(security_message)
    elif severity.upper() == "WARNING":
        logger.warning(security_message)
    else:
        logger.info(security_message)


def log_operation(operation: str, target: str, success: bool, details: dict = None):
    """
    Registrar operación del sistema
    
    Args:
        operation (str): Tipo de operación
        target (str): Objetivo de la operación
        success (bool): Si la operación fue exitosa
        details (dict): Detalles adicionales
    """
    logger = get_logger('operations')
    
    status = "SUCCESS" if success else "FAILED"
    message = f"OPERATION[{operation}][{status}]: target={target}"
    
    if details:
        message += f" details={json.dumps(details, default=str)}"
    
    if success:
        logger.info(message)
    else:
        logger.error(message)


def rotate_old_logs(log_dir: str = "logs", days_to_keep: int = 30):
    """
    Rotar y eliminar logs antiguos
    
    Args:
        log_dir (str): Directorio de logs
        days_to_keep (int): Días a mantener los logs
    """
    try:
        import time
        from datetime import datetime, timedelta
        
        log_path = Path(log_dir)
        if not log_path.exists():
            return
        
        # Calcular fecha límite
        cutoff_date = datetime.now() - timedelta(days=days_to_keep)
        cutoff_timestamp = cutoff_date.timestamp()
        
        # Buscar archivos de log
        log_files = list(log_path.glob("usb_cleaner_*.log"))
        log_files.extend(list(log_path.glob("usb_cleaner_errors_*.log")))
        
        deleted_count = 0
        freed_space = 0
        
        for log_file in log_files:
            try:
                # Obtener fecha de modificación
                file_stat = log_file.stat()
                file_timestamp = file_stat.st_mtime
                
                # Si el archivo es más antiguo que la fecha límite
                if file_timestamp < cutoff_timestamp:
                    file_size = file_stat.st_size
                    log_file.unlink()
                    
                    deleted_count += 1
                    freed_space += file_size
                    
            except Exception as e:
                get_logger().warning(f"Error al eliminar log antiguo {log_file}: {e}")
        
        if deleted_count > 0:
            get_logger().info(f"Logs antiguos eliminados: {deleted_count} archivos, {freed_space} bytes liberados")
            
    except Exception as e:
        get_logger().error(f"Error al rotar logs antiguos: {e}")


# Import json for logging functions
import json