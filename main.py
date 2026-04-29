#!/usr/bin/env python3
"""
USB Malware Cleaner - Main Application
Sistema de limpieza de memorias USB con aislamiento para seguridad
"""

import sys
import logging
from pathlib import Path

from src.core.usb_detector import USBDetector
from src.core.sandbox_manager import SandboxManager
from src.core.malware_scanner import MalwareScanner
from src.core.cleaner import Cleaner
from src.core.report_generator import ReportGenerator
from src.cli.interface import CLIInterface
from src.utils.logger import setup_logging
from src.utils.config import Config


def main():
    """Función principal de la aplicación"""
    try:
        # Configurar logging
        setup_logging()
        logger = logging.getLogger(__name__)
        
        logger.info("Iniciando USB Malware Cleaner")
        
        # Cargar configuración
        config = Config()
        
        # Inicializar componentes principales
        usb_detector = USBDetector()
        sandbox_manager = SandboxManager()
        malware_scanner = MalwareScanner(signatures_dir="signatures", config=config)
        cleaner = Cleaner()
        report_generator = ReportGenerator()
        
        # Inicializar interfaz CLI
        cli = CLIInterface(
            usb_detector=usb_detector,
            sandbox_manager=sandbox_manager,
            malware_scanner=malware_scanner,
            cleaner=cleaner,
            report_generator=report_generator,
            config=config
        )
        
        # Ejecutar interfaz
        cli.run()
        
    except KeyboardInterrupt:
        logger.info("Aplicación interrumpida por el usuario")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Error crítico en la aplicación: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
