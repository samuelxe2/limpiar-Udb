"""
CLI Interface Module
Interfaz de línea de comandos para USB Malware Cleaner
"""

import os
import sys
import logging
import argparse
from pathlib import Path
from typing import Optional, Dict, List
import time
import json
from datetime import datetime


class CLIInterface:
    """Interfaz de línea de comandos para el sistema"""
    
    def __init__(self, usb_detector, sandbox_manager, malware_scanner, cleaner, report_generator, config):
        self.logger = logging.getLogger(__name__)
        self.usb_detector = usb_detector
        self.sandbox_manager = sandbox_manager
        self.malware_scanner = malware_scanner
        self.cleaner = cleaner
        self.report_generator = report_generator
        self.config = config
        
        # Archivo para guardar dispositivos previos
        self.devices_history_file = Path("logs") / "devices_history.json"
        self.devices_history_file.parent.mkdir(exist_ok=True)
        
        # Colores para la terminal
        self.colors = {
            'red': '\033[91m',
            'green': '\033[92m',
            'yellow': '\033[93m',
            'blue': '\033[94m',
            'purple': '\033[95m',
            'cyan': '\033[96m',
            'white': '\033[97m',
            'reset': '\033[0m',
            'bold': '\033[1m'
        }
        
        # Verificar si la terminal soporta colores
        self.use_colors = self._check_color_support()
    
    def _check_color_support(self) -> bool:
        """Verificar si la terminal soporta colores"""
        try:
            # Verificar si está en una terminal real
            if not hasattr(sys.stdout, 'isatty') or not sys.stdout.isatty():
                return False
            
            # Verificar variable de entorno
            if os.environ.get('TERM') == 'dumb':
                return False
            
            return True
        except Exception:
            return False
    
    def _colorize(self, text: str, color: str) -> str:
        """Aplicar color al texto si está disponible"""
        if not self.use_colors:
            return text
        
        color_code = self.colors.get(color, '')
        reset_code = self.colors.get('reset', '')
        
        return f"{color_code}{text}{reset_code}"
    
    def run(self):
        """Ejecutar la interfaz CLI"""
        self._show_welcome()
        
        try:
            while True:
                self._show_main_menu()
                choice = input("\nSeleccione una opción: ").strip()
                
                if choice == '1':
                    self._scan_usb_menu()
                elif choice == '2':
                    self._list_usb_devices()
                elif choice == '3':
                    self._view_reports()
                elif choice == '4':
                    self._settings_menu()
                elif choice == '5':
                    self._auto_monitor_mode()
                elif choice == '6':
                    self._show_help()
                elif choice == '7':
                    self._exit_program()
                    break
                else:
                    print(self._colorize("Opción inválida. Por favor, seleccione una opción válida.", "red"))
                
                input("\nPresione Enter para continuar...")
                
        except KeyboardInterrupt:
            self._exit_program()
        except Exception as e:
            self.logger.error(f"Error en la interfaz CLI: {e}")
            print(self._colorize(f"Error crítico: {e}", "red"))
    
    def _show_welcome(self):
        """Mostrar mensaje de bienvenida"""
        welcome_text = f"""
{self._colorize('='*80, 'cyan')}
{self._colorize('    USB MALWARE CLEANER - SISTEMA DE LIMPIEZA SEGURA', 'bold')}
{self._colorize('='*80, 'cyan')}

{self._colorize('⚠️  ADVERTENCIA DE SEGURIDAD:', 'yellow')}
Este sistema opera en modo aislado para prevenir la ejecución de malware.
No intente ejecutar archivos directamente desde dispositivos USB infectados.

{self._colorize('🔒 MODO DE FUNCIONAMIENTO:', 'green')}
- Detección automática de dispositivos USB
- Análisis en entorno sandbox aislado
- Detección de malware por firmas y heurística
- Limpieza automática de amenazas
- Generación de reportes detallados

{self._colorize('📝 IMPORTANTE:', 'yellow')}
Este software debe ejecutarse con permisos de administrador.
"""
        print(welcome_text)
    
    def _show_main_menu(self):
        """Mostrar menú principal"""
        menu_text = f"""
{self._colorize('MENU PRINCIPAL', 'bold')}
{self._colorize('-'*40, 'cyan')}

1. {self._colorize('Escanear dispositivo USB', 'green')} - Análisis completo con detección de malware
2. {self._colorize('Listar dispositivos USB', 'blue')} - Ver dispositivos conectados
3. {self._colorize('Ver reportes', 'purple')} - Historial de análisis y reportes
4. {self._colorize('Configuración', 'yellow')} - Ajustes del sistema
5. {self._colorize('Monitoreo Automático', 'cyan')} - Detectar y limpiar discos automáticamente
6. {self._colorize('Ayuda', 'cyan')} - Información y guía de uso
7. {self._colorize('Salir', 'red')} - Cerrar el programa

{self._colorize('Seleccione una opción (1-7):', 'white')}
"""
        print(menu_text)
    
    def _scan_usb_menu(self):
        """Menú de escaneo USB"""
        print(f"\n{self._colorize('=== ESCANEO DE DISPOSITIVO USB ===', 'cyan')}")
        
        # Listar dispositivos disponibles
        devices = self.usb_detector.get_usb_devices()
        
        if not devices:
            print(self._colorize("No se encontraron dispositivos USB conectados.", "yellow"))
            return
        
        print(f"\n{self._colorize('Dispositivos USB detectados:', 'green')}")
        for i, device in enumerate(devices, 1):
            print(f"{i}. {device['volume_name']} ({device['mount_point']}) - {self._format_size(device['size'])}")
        
        try:
            choice = input(f"\nSeleccione el dispositivo a escanear (1-{len(devices)}) o 'c' para cancelar: ").strip()
            
            if choice.lower() == 'c':
                return
            
            device_index = int(choice) - 1
            if 0 <= device_index < len(devices):
                selected_device = devices[device_index]
                self._perform_full_scan(selected_device)
            else:
                print(self._colorize("Selección inválida.", "red"))
                
        except ValueError:
            print(self._colorize("Entrada inválida.", "red"))
    
    def _perform_full_scan(self, device: Dict):
        """Realizar escaneo completo del dispositivo"""
        print(f"\n{self._colorize('Iniciando análisis completo...', 'cyan')}")
        print(f"Dispositivo: {device['volume_name']} ({device['mount_point']})")
        
        try:
            # Paso 1: Crear entorno sandbox
            print(f"\n{self._colorize('1. Creando entorno aislado...', 'yellow')}")
            sandbox_path = self.sandbox_manager.create_sandbox(device['mount_point'])
            
            if not sandbox_path:
                print(self._colorize("Error al crear entorno sandbox.", "red"))
                return
            
            print(f"{self._colorize('✓ Entorno sandbox creado exitosamente', 'green')}")
            
            # Paso 2: Escanear en busca de malware
            print(f"\n{self._colorize('2. Escaneando archivos en busca de malware...', 'yellow')}")
            
            sandbox_usb_path = self.sandbox_manager.get_sandbox_path(sandbox_path, 'usb_content')
            scan_results = self.malware_scanner.scan_directory(sandbox_usb_path)
            
            print(f"{self._colorize('✓ Escaneo completado', 'green')}")
            
            # Mostrar resultados del escaneo
            self._display_scan_results(scan_results)
            
            # Paso 3: Limpieza si se encontraron amenazas
            if scan_results.get('infected_files'):
                print(f"\n{self._colorize('3. Iniciando proceso de limpieza...', 'yellow')}")
                
                cleaning_results = self.cleaner.clean_device(scan_results)
                self._display_cleaning_results(cleaning_results)
            else:
                print(f"\n{self._colorize('✓ No se encontraron amenazas. El dispositivo está limpio.', 'green')}")
                cleaning_results = None
            
            # Paso 4: Generar reporte
            print(f"\n{self._colorize('4. Generando reporte...', 'yellow')}")
            
            json_report = self.report_generator.generate_json_report(scan_results, cleaning_results, device)
            txt_report = self.report_generator.generate_text_report(scan_results, cleaning_results, device)
            
            print(f"{self._colorize('✓ Reportes generados:', 'green')}")
            print(f"  - JSON: {json_report}")
            print(f"  - Texto: {txt_report}")
            
            # Paso 5: Limpiar sandbox
            print(f"\n{self._colorize('5. Limpiando entorno...', 'yellow')}")
            self.sandbox_manager.cleanup_sandbox(sandbox_path)
            print(f"{self._colorize('✓ Entorno limpiado', 'green')}")
            
            # Resumen final
            self._show_final_summary(scan_results, cleaning_results)
            
        except Exception as e:
            self.logger.error(f"Error durante el escaneo: {e}")
            print(self._colorize(f"Error durante el escaneo: {e}", "red"))
            
            # Intentar limpiar sandbox en caso de error
            if 'sandbox_path' in locals():
                try:
                    self.sandbox_manager.cleanup_sandbox(sandbox_path)
                except Exception:
                    pass
    
    def _display_scan_results(self, scan_results: Dict):
        """Mostrar resultados del escaneo"""
        print(f"\n{self._colorize('RESULTADOS DEL ESCANEO', 'bold')}")
        print("-" * 50)
        
        if scan_results.get('error'):
            print(self._colorize(f"Error en el escaneo: {scan_results['error']}", "red"))
            return
        
        summary = scan_results.get('summary', {})
        infected_files = scan_results.get('infected_files', [])
        
        print(f"Total de archivos escaneados: {summary.get('total_files_scanned', 0)}")
        print(f"Archivos infectados: {len(infected_files)}")
        print(f"Total de amenazas: {summary.get('total_threats', 0)}")
        
        risk_level = scan_results.get('risk_level', 'unknown')
        risk_color = {
            'low': 'green',
            'medium': 'yellow',
            'high': 'red',
            'critical': 'red'
        }.get(risk_level, 'white')
        
        print(f"Nivel de riesgo: {self._colorize(risk_level.upper(), risk_color)}")
        
        if infected_files:
            print(f"\n{self._colorize('ARCHIVOS INFECTADOS:', 'red')}")
            for file_result in infected_files[:5]:  # Mostrar máximo 5
                print(f"  - {file_result['file_path']}")
                print(f"    Amenazas: {len(file_result.get('threats_found', []))}")
                print(f"    Riesgo: {file_result.get('risk_level', 'unknown')}")
            
            if len(infected_files) > 5:
                print(f"  ... y {len(infected_files) - 5} archivos más")
    
    def _display_cleaning_results(self, cleaning_results: Dict):
        """Mostrar resultados de la limpieza"""
        print(f"\n{self._colorize('RESULTADOS DE LA LIMPIEZA', 'bold')}")
        print("-" * 50)
        
        summary = cleaning_results.get('summary', {})
        
        print(f"Archivos procesados: {summary.get('total_files_cleaned', 0)}")
        print(f"Archivos en cuarentena: {summary.get('files_quarantined', 0)}")
        print(f"Archivos restaurados: {summary.get('files_restored', 0)}")
        
        if cleaning_results.get('errors'):
            print(f"\n{self._colorize('Errores durante la limpieza:', 'yellow')}")
            for error in cleaning_results['errors'][:3]:
                print(f"  - {error}")
    
    def _show_final_summary(self, scan_results: Dict, cleaning_results: Optional[Dict]):
        """Mostrar resumen final"""
        print(f"\n{self._colorize('=== RESUMEN FINAL ===', 'cyan')}")
        
        if scan_results.get('infected_files'):
            if cleaning_results and cleaning_results.get('summary', {}).get('files_quarantined', 0) > 0:
                print(self._colorize("✅ LIMPIEZA COMPLETADA EXITOSAMENTE", 'green'))
                print("El dispositivo ha sido limpiado de amenazas.")
                print("Se recomienda volver a escanear en el futuro para verificar.")
            else:
                print(self._colorize("⚠️  SE ENCONTRARON AMENAZAS", 'yellow'))
                print("Se detectaron amenazas pero no se pudieron eliminar todas.")
                print("Considere formatear el dispositivo si persiste el problema.")
        else:
            print(self._colorize("✅ DISPOSITIVO LIMPIO", 'green'))
            print("No se encontraron amenazas en el dispositivo.")
    
    def _list_usb_devices(self):
        """Listar dispositivos USB conectados"""
        print(f"\n{self._colorize('=== DISPOSITIVOS USB CONECTADOS ===', 'cyan')}")
        
        devices = self.usb_detector.get_usb_devices()
        
        if not devices:
            print(self._colorize("No se encontraron dispositivos USB conectados.", "yellow"))
            return
        
        print(f"\n{self._colorize('Dispositivos encontrados:', 'green')} {len(devices)}")
        
        for i, device in enumerate(devices, 1):
            print(f"\n{i}. {self._colorize(device['volume_name'], 'bold')} ({device['mount_point']})")
            print(f"   Sistema de archivos: {device.get('filesystem', 'Desconocido')}")
            print(f"   Capacidad total: {self._format_size(device.get('size', 0))}")
            print(f"   Espacio libre: {self._format_size(device.get('free_space', 0))}")
            print(f"   Sistema: {device.get('system', 'Desconocido')}")
    
    def _view_reports(self):
        """Ver reportes generados"""
        print(f"\n{self._colorize('=== REPORTES GENERADOS ===', 'cyan')}")
        
        reports = self.report_generator.get_report_history(limit=10)
        
        if not reports:
            print(self._colorize("No se encontraron reportes generados.", "yellow"))
            return
        
        print(f"\n{self._colorize('Últimos reportes:', 'green')}")
        
        for i, report in enumerate(reports, 1):
            print(f"\n{i}. {self._colorize(report['device_name'], 'bold')} - {report['timestamp']}")
            print(f"   Tipo: {report['file_type'].upper()}")
            print(f"   Tamaño: {report['file_size']}")
            print(f"   Archivo: {report['filename']}")
        
        print(f"\n{self._colorize('Los reportes se encuentran en el directorio: reports/', 'blue')}")
    
    def _settings_menu(self):
        """Menú de configuración"""
        print(f"\n{self._colorize('=== CONFIGURACIÓN ===', 'cyan')}")
        
        # Mostrar configuración actual
        print(f"\n{self._colorize('Configuración actual:', 'green')}")
        print(f"Nivel de logging: {self.config.get('logging.level', 'INFO')}")
        print(f"Sandbox habilitado: {self.config.get('security.sandbox_enabled', True)}")
        print(f"Montaje solo lectura: {self.config.get('security.read_only_mount', True)}")
        print(f"Cuarentena habilitada: {self.config.get('security.quarantine_enabled', True)}")
        print(f"Auto-limpieza bajo riesgo: {self.config.get('security.auto_clean_low_risk', True)}")
        print(f"ClamAV habilitado: {self.config.get('engines.clamav.enabled', False)}")
        
        print(f"\n{self._colorize('Opciones de configuración:', 'yellow')}")
        print("1. Cambiar nivel de logging")
        print("2. Alternar sandbox")
        print("3. Alternar montaje solo lectura")
        print("4. Alternar cuarentena")
        print("5. Alternar auto-limpieza")
        print("6. Alternar ClamAV")
        print("7. Ver configuración completa")
        print("8. Restablecer configuración por defecto")
        print("9. Volver al menú principal")
        
        try:
            choice = input("\nSeleccione una opción: ").strip()
            
            if choice == '1':
                self._change_log_level()
            elif choice == '2':
                self._toggle_setting('security.sandbox_enabled', 'Sandbox')
            elif choice == '3':
                self._toggle_setting('security.read_only_mount', 'Montaje solo lectura')
            elif choice == '4':
                self._toggle_setting('security.quarantine_enabled', 'Cuarentena')
            elif choice == '5':
                self._toggle_setting('security.auto_clean_low_risk', 'Auto-limpieza')
            elif choice == '6':
                self._toggle_setting('engines.clamav.enabled', 'ClamAV')
            elif choice == '7':
                print(f"\n{self.config}")
            elif choice == '8':
                if input("¿Confirmar restablecimiento? (s/n): ").lower() == 's':
                    self.config.reset_to_defaults()
                    print(self._colorize("Configuración restablecida.", "green"))
            elif choice == '9':
                return
            else:
                print(self._colorize("Opción inválida.", "red"))
                
        except Exception as e:
            self.logger.error(f"Error en configuración: {e}")
            print(self._colorize(f"Error: {e}", "red"))
    
    def _change_log_level(self):
        """Cambiar nivel de logging"""
        print(f"\n{self._colorize('Niveles de logging disponibles:', 'yellow')}")
        print("1. DEBUG - Máximo detalle")
        print("2. INFO - Información general")
        print("3. WARNING - Advertencias")
        print("4. ERROR - Solo errores")
        print("5. CRITICAL - Solo errores críticos")
        
        levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        
        try:
            choice = input("\nSeleccione nivel: ").strip()
            level_index = int(choice) - 1
            
            if 0 <= level_index < len(levels):
                self.config.set('logging.level', levels[level_index])
                print(self._colorize(f"Nivel de logging cambiado a: {levels[level_index]}", "green"))
            else:
                print(self._colorize("Selección inválida.", "red"))
                
        except (ValueError, IndexError):
            print(self._colorize("Entrada inválida.", "red"))
    
    def _toggle_setting(self, setting_path: str, setting_name: str):
        """Alternar configuración booleana"""
        current_value = self.config.get(setting_path, True)
        new_value = not current_value
        
        self.config.set(setting_path, new_value)
        status = "habilitado" if new_value else "deshabilitado"
        
        print(self._colorize(f"{setting_name} {status}.", "green"))
    
    def _show_help(self):
        """Mostrar ayuda"""
        help_text = f"""
{self._colorize('=== AYUDA - USB MALWARE CLEANER ===', 'cyan')}

{self._colorize('DESCRIPCIÓN:', 'bold')}
Sistema de limpieza de memorias USB infectadas con malware, que funciona
en modo aislado para evitar que el malware infecte el computador anfitrión.

{self._colorize('CARACTERÍSTICAS PRINCIPALES:', 'bold')}
• Modo de aislamiento con sandbox para análisis seguro
• Detección de malware por firmas y análisis heurístico
• Limpieza automática de amenazas comunes de USB
• Restauración de archivos ocultos por malware
• Generación de reportes en JSON y texto
• Compatible con Windows y Linux

{self._colorize('TIPOS DE MALWARE DETECTADOS:', 'bold')}
• Archivos autorun.inf maliciosos
• Accesos directos falsos (.lnk)
• Archivos ejecutables sospechosos
• Archivos ocultos maliciosos
• Scripts maliciosos (.bat, .vbs, .ps1)
• Archivos con doble extensión (ofuscación)

{self._colorize('PROCESO DE LIMPIEZA:', 'bold')}
1. Detección segura del dispositivo USB
2. Creación de entorno sandbox aislado
3. Análisis completo de archivos
4. Eliminación de amenazas detectadas
5. Restauración de archivos legítimos
6. Generación de reporte detallado

{self._colorize('SEGURIDAD:', 'bold')}
• No ejecuta archivos de la USB directamente
• Opera inicialmente en modo solo lectura
• Utiliza sandbox para aislamiento completo
• Registra todas las acciones en logs seguros
• Valida extensiones peligrosas antes del acceso

{self._colorize('REQUISITOS:', 'bold')}
• Python 3.7 o superior
• Permisos de administrador/root
• Sistema operativo: Windows 10+ o Linux

{self._colorize('INFORMACIÓN DE CONTACTO:', 'bold')}
Para reportar problemas o sugerencias:
• GitHub: [URL del proyecto]
• Email: [Email de soporte]

{self._colorize('⚠️  AVISO LEGAL:', 'yellow')}
Este software se proporciona "tal cual" sin garantías. El uso es bajo
su propio riesgo. Siempre mantenga copias de seguridad de datos importantes.
"""
        print(help_text)
    
    def _exit_program(self):
        """Salir del programa"""
        print(f"\n{self._colorize('Cerrando USB Malware Cleaner...', 'cyan')}")
        print(self._colorize("¡Gracias por usar el sistema!", "green"))
        
        # Limpiar cualquier sandbox activo
        try:
            active_sandboxes = self.sandbox_manager.list_active_sandboxes()
            for sandbox in active_sandboxes:
                self.sandbox_manager.cleanup_sandbox(sandbox['directory'])
        except Exception as e:
            self.logger.warning(f"Error al limpiar sandboxes al salir: {e}")
        
        sys.exit(0)
    
    def _format_size(self, size_bytes: int) -> str:
        """Formatear tamaño en bytes a unidades legibles"""
        try:
            if size_bytes == 0:
                return "0 B"
            
            size_names = ["B", "KB", "MB", "GB", "TB"]
            i = 0
            size = float(size_bytes)
            
            while size >= 1024.0 and i < len(size_names) - 1:
                size /= 1024.0
                i += 1
            
            return f"{size:.1f} {size_names[i]}"
        except Exception:
            return "Unknown"
    
    def _load_devices_history(self) -> Dict[str, str]:
        """Cargar historial de dispositivos previos"""
        try:
            if self.devices_history_file.exists():
                with open(self.devices_history_file, 'r') as f:
                    return json.load(f)
        except Exception as e:
            self.logger.warning(f"Error al cargar historial de dispositivos: {e}")
        
        return {}
    
    def _save_devices_history(self, devices: List[Dict]):
        """Guardar historial de dispositivos"""
        try:
            devices_dict = {}
            for device in devices:
                devices_dict[device['mount_point']] = device['volume_name']
            
            with open(self.devices_history_file, 'w') as f:
                json.dump(devices_dict, f, indent=2)
        except Exception as e:
            self.logger.error(f"Error al guardar historial de dispositivos: {e}")
    
    def _detect_new_devices(self) -> List[Dict]:
        """Detectar nuevos dispositivos USB conectados"""
        try:
            # Obtener dispositivos actuales
            current_devices = self.usb_detector.get_usb_devices()
            
            # Cargar dispositi previos
            history = self._load_devices_history()
            
            # Detectar nuevos
            new_devices = []
            for device in current_devices:
                if device['mount_point'] not in history:
                    new_devices.append(device)
            
            # Actualizar historial
            self._save_devices_history(current_devices)
            
            return new_devices
            
        except Exception as e:
            self.logger.error(f"Error al detectar nuevos dispositivos: {e}")
            return []
    
    def _auto_monitor_mode(self):
        """Modo de monitoreo automático - Detecta y limpia discos automáticamente"""
        print(f"\n{self._colorize('=== MONITOREO AUTOMATICO ===', 'cyan')}")
        print(self._colorize("Monitoreando conexión de dispositivos USB...", "yellow"))
        print(self._colorize("Presione Ctrl+C para detener el monitoreo\n", "yellow"))
        
        self.logger.info("Iniciando monitoreo automático de dispositivos USB")
        
        try:
            monitor_iterations = 0
            
            while True:
                try:
                    monitor_iterations += 1
                    new_devices = self._detect_new_devices()
                    
                    if new_devices:
                        print(f"\n{self._colorize('ALERTA: Se detectó nuevo dispositivo USB', 'bold')}")
                        print(self._colorize('='*60, 'yellow'))
                        
                        for device in new_devices:
                            print(f"\nNombre: {self._colorize(device['volume_name'], 'bold')}")
                            print(f"Punto de montaje: {device['mount_point']}")
                            print(f"Capacidad: {self._format_size(device.get('size', 0))}")
                            print(f"Sistema de archivos: {device.get('filesystem', 'Desconocido')}")
                            
                            # Ejecutar limpieza automática
                            print(f"\n{self._colorize('Iniciando limpieza automática...', 'green')}")
                            self._auto_clean_device(device)
                    else:
                        # Mostrar estado periódicamente
                        if monitor_iterations % 12 == 0:  # Cada 60 segundos (12 * 5 segundos)
                            current_devices = self.usb_detector.get_usb_devices()
                            print(f"[{datetime.now().strftime('%H:%M:%S')}] Monitoreando... Dispositivos activos: {len(current_devices)}")
                    
                    # Esperar antes de siguiente verificación
                    time.sleep(5)
                    
                except Exception as e:
                    self.logger.error(f"Error durante monitoreo: {e}")
                    print(self._colorize(f"Error: {e}", "red"))
                    time.sleep(5)
                    
        except KeyboardInterrupt:
            print(f"\n{self._colorize('Monitoreo detenido por el usuario', 'yellow')}")
            self.logger.info("Monitoreo automático detenido")
    
    def _auto_clean_device(self, device: Dict):
        """Ejecutar limpieza automática en un dispositivo"""
        try:
            # Crear sandbox
            print(f"{self._colorize('1. Creando entorno aislado...', 'cyan')}")
            sandbox_path = self.sandbox_manager.create_sandbox(device['mount_point'])
            
            if not sandbox_path:
                print(self._colorize("Error al crear sandbox", "red"))
                return False
            
            print(f"{self._colorize('   Entorno aislado creado', 'green')}")
            
            # Escanear
            print(f"{self._colorize('2. Escaneando en busca de malware...', 'cyan')}")
            sandbox_usb_path = self.sandbox_manager.get_sandbox_path(sandbox_path, 'usb_content')
            scan_results = self.malware_scanner.scan_directory(sandbox_usb_path)
            
            infected_count = len(scan_results.get('infected_files', []))
            threat_count = scan_results.get('summary', {}).get('total_threats', 0)
            
            print(f"{self._colorize(f'   Escaneo completado: {infected_count} archivos infectados, {threat_count} amenazas', 'green')}")
            
            # Si hay amenazas, limpiar
            if scan_results.get('infected_files'):
                print(f"{self._colorize('3. Limpiando amenazas...', 'cyan')}")
                cleaning_results = self.cleaner.clean_device(scan_results)
                
                cleaned_count = cleaning_results.get('summary', {}).get('files_quarantined', 0)
                print(f"{self._colorize(f'   Limpieza completada: {cleaned_count} archivos en cuarentena', 'green')}")
            else:
                print(f"{self._colorize('   Dispositivo limpio, no se encontraron amenazas', 'green')}")
                cleaning_results = None
            
            # Generar reporte
            print(f"{self._colorize('4. Generando reporte...', 'cyan')}")
            json_report = self.report_generator.generate_json_report(scan_results, cleaning_results, device)
            print(f"{self._colorize(f'   Reporte guardado: {json_report}', 'green')}")
            
            # Limpiar sandbox
            print(f"{self._colorize('5. Limpiando entorno...', 'cyan')}")
            self.sandbox_manager.cleanup_sandbox(sandbox_path)
            print(f"{self._colorize('   Entorno limpiado', 'green')}")
            
            # Resumen
            print(f"\n{self._colorize('='*60, 'cyan')}")
            if scan_results.get('infected_files') and cleaning_results:
                status = self._colorize("DISPOSITIVO LIMPIADO EXITOSAMENTE", 'green')
                print(f"Resultado: {status}")
            else:
                status = self._colorize("DISPOSITIVO LIMPIO (Sin amenazas)", 'green')
                print(f"Resultado: {status}")
            print(f"{self._colorize('='*60, 'cyan')}\n")
            
            self.logger.info(f"Limpieza automática completada para {device['volume_name']}")
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error durante limpieza automática: {e}")
            print(self._colorize(f"Error: {e}", "red"))
            
            # Intentar limpiar sandbox
            if 'sandbox_path' in locals():
                try:
                    self.sandbox_manager.cleanup_sandbox(sandbox_path)
                except Exception:
                    pass
            
            return False
