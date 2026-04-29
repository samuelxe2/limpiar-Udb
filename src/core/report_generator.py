"""
Report Generator Module
Generación de reportes en JSON y PDF de los resultados del análisis
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime
import platform


class ReportGenerator:
    """Generador de reportes de análisis y limpieza"""
    
    def __init__(self, reports_dir: str = "reports"):
        self.logger = logging.getLogger(__name__)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(exist_ok=True)
        
        # Información del sistema
        self.system_info = {
            'platform': platform.system(),
            'platform_version': platform.version(),
            'platform_release': platform.release(),
            'architecture': platform.architecture()[0],
            'processor': platform.processor(),
            'hostname': platform.node()
        }
    
    def generate_json_report(self, scan_results: Dict, cleaning_results: Optional[Dict] = None, 
                           usb_info: Optional[Dict] = None) -> str:
        """
        Generar reporte en formato JSON
        
        Args:
            scan_results (Dict): Resultados del escaneo
            cleaning_results (Optional[Dict]): Resultados de la limpieza
            usb_info (Optional[Dict]): Información del dispositivo USB
            
        Returns:
            str: Ruta del archivo JSON generado
        """
        try:
            # Crear estructura completa del reporte
            report = {
                'report_metadata': {
                    'version': '1.0',
                    'generated_at': datetime.now().isoformat(),
                    'report_type': 'usb_malware_analysis',
                    'generator': 'USB Malware Cleaner'
                },
                'system_information': self.system_info,
                'usb_device_information': usb_info or {},
                'scan_results': scan_results,
                'cleaning_results': cleaning_results or {},
                'summary': self._generate_summary(scan_results, cleaning_results)
            }
            
            # Generar nombre de archivo
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            device_name = usb_info.get('volume_name', 'unknown_device') if usb_info else 'unknown_device'
            
            # Sanitizar nombre del dispositivo
            safe_device_name = "".join(c for c in device_name if c.isalnum() or c in (' ', '-', '_')).rstrip()
            safe_device_name = safe_device_name.replace(' ', '_')
            
            json_filename = f"usb_analysis_{safe_device_name}_{timestamp}.json"
            json_path = self.reports_dir / json_filename
            
            # Guardar JSON con formato
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False, default=str)
            
            self.logger.info(f"Reporte JSON generado: {json_path}")
            return str(json_path)
            
        except Exception as e:
            self.logger.error(f"Error al generar reporte JSON: {e}")
            raise
    
    def generate_text_report(self, scan_results: Dict, cleaning_results: Optional[Dict] = None,
                           usb_info: Optional[Dict] = None) -> str:
        """
        Generar reporte en formato de texto plano legible
        
        Args:
            scan_results (Dict): Resultados del escaneo
            cleaning_results (Optional[Dict]): Resultados de la limpieza
            usb_info (Optional[Dict]): Información del dispositivo USB
            
        Returns:
            str: Ruta del archivo de texto generado
        """
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            device_name = usb_info.get('volume_name', 'unknown_device') if usb_info else 'unknown_device'
            safe_device_name = "".join(c for c in device_name if c.isalnum() or c in (' ', '-', '_')).rstrip()
            safe_device_name = safe_device_name.replace(' ', '_')
            
            txt_filename = f"usb_analysis_{safe_device_name}_{timestamp}.txt"
            txt_path = self.reports_dir / txt_filename
            
            with open(txt_path, 'w', encoding='utf-8') as f:
                # Encabezado
                f.write("=" * 80 + "\n")
                f.write("           USB MALWARE CLEANER - REPORTE DE ANÁLISIS\n")
                f.write("=" * 80 + "\n\n")
                
                # Información del sistema
                f.write("INFORMACIÓN DEL SISTEMA\n")
                f.write("-" * 40 + "\n")
                f.write(f"Sistema Operativo: {self.system_info['platform']} {self.system_info['platform_version']}\n")
                f.write(f"Arquitectura: {self.system_info['architecture']}\n")
                f.write(f"Fecha del análisis: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                
                # Información del dispositivo USB
                if usb_info:
                    f.write("INFORMACIÓN DEL DISPOSITIVO USB\n")
                    f.write("-" * 40 + "\n")
                    f.write(f"Nombre del volumen: {usb_info.get('volume_name', 'N/A')}\n")
                    f.write(f"Punto de montaje: {usb_info.get('mount_point', 'N/A')}\n")
                    f.write(f"Sistema de archivos: {usb_info.get('filesystem', 'N/A')}\n")
                    f.write(f"Capacidad total: {self._format_size(usb_info.get('size', 0))}\n")
                    f.write(f"Espacio libre: {self._format_size(usb_info.get('free_space', 0))}\n\n")
                
                # Resultados del escaneo
                f.write("RESULTADOS DEL ESCANEO\n")
                f.write("-" * 40 + "\n")
                
                if scan_results.get('error'):
                    f.write(f"ERROR EN EL ESCANEO: {scan_results['error']}\n\n")
                else:
                    summary = scan_results.get('summary', {})
                    f.write(f"Total de archivos escaneados: {summary.get('total_files_scanned', 0)}\n")
                    f.write(f"Archivos infectados: {len(scan_results.get('infected_files', []))}\n")
                    f.write(f"Total de amenazas encontradas: {summary.get('total_threats', 0)}\n")
                    f.write(f"Nivel de riesgo general: {scan_results.get('risk_level', 'unknown').upper()}\n\n")
                    
                    # Detalles de amenazas
                    if scan_results.get('infected_files'):
                        f.write("ARCHIVOS INFECTADOS DETECTADOS:\n")
                        f.write("-" * 30 + "\n")
                        
                        for file_result in scan_results['infected_files']:
                            f.write(f"\nArchivo: {file_result['file_path']}\n")
                            f.write(f"  Tamaño: {self._format_size(file_result.get('file_size', 0))}\n")
                            f.write(f"  Nivel de riesgo: {file_result.get('risk_level', 'unknown').upper()}\n")
                            f.write(f"  Amenazas encontradas: {len(file_result.get('threats_found', []))}\n")
                            
                            if file_result.get('threats_found'):
                                f.write("  Detalles de amenazas:\n")
                                for threat in file_result['threats_found']:
                                    f.write(f"    - {threat.get('name', 'Unknown')}: {threat.get('description', 'No description')}\n")
                
                # Resultados de la limpieza
                if cleaning_results:
                    f.write("\nRESULTADOS DE LA LIMPIEZA\n")
                    f.write("-" * 40 + "\n")
                    
                    cleaning_summary = cleaning_results.get('summary', {})
                    f.write(f"Total de archivos procesados: {cleaning_summary.get('total_files_cleaned', 0)}\n")
                    f.write(f"Archivos puestos en cuarentena: {cleaning_summary.get('files_quarantined', 0)}\n")
                    f.write(f"Archivos restaurados: {cleaning_summary.get('files_restored', 0)}\n")
                    f.write(f"Errores durante la limpieza: {cleaning_summary.get('errors_count', 0)}\n\n")
                    
                    if cleaning_results.get('files_cleaned'):
                        f.write("ACCIONES DE LIMPIEZA REALIZADAS:\n")
                        f.write("-" * 35 + "\n")
                        
                        for cleaned_file in cleaning_results['files_cleaned']:
                            f.write(f"\nArchivo: {cleaned_file['file_path']}\n")
                            f.write(f"  Acción realizada: {cleaned_file.get('action_taken', 'none')}\n")
                            f.write(f"  En cuarentena: {'Sí' if cleaned_file.get('quarantined') else 'No'}\n")
                            f.write(f"  Restaurado: {'Sí' if cleaned_file.get('restored') else 'No'}\n")
                            
                            if cleaned_file.get('errors'):
                                f.write("  Errores:\n")
                                for error in cleaned_file['errors']:
                                    f.write(f"    - {error}\n")
                
                # Recomendaciones
                f.write("\nRECOMENDACIONES\n")
                f.write("-" * 40 + "\n")
                recommendations = self._generate_recommendations(scan_results, cleaning_results)
                for recommendation in recommendations:
                    f.write(f"{recommendation}\n")
                
                # Pie de página
                f.write("\n" + "=" * 80 + "\n")
                f.write(f"Reporte generado por USB Malware Cleaner v1.0\n")
                f.write(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("=" * 80 + "\n")
            
            self.logger.info(f"Reporte de texto generado: {txt_path}")
            return str(txt_path)
            
        except Exception as e:
            self.logger.error(f"Error al generar reporte de texto: {e}")
            raise
    
    def _generate_summary(self, scan_results: Dict, cleaning_results: Optional[Dict]) -> Dict:
        """Generar resumen ejecutivo del análisis"""
        summary = {
            'overall_status': 'clean',
            'total_files_scanned': 0,
            'infected_files_count': 0,
            'threats_eliminated': 0,
            'files_restored': 0,
            'risk_assessment': 'low',
            'recommended_actions': []
        }
        
        try:
            # Análisis de escaneo
            if scan_results and not scan_results.get('error'):
                scan_summary = scan_results.get('summary', {})
                summary['total_files_scanned'] = scan_summary.get('total_files_scanned', 0)
                summary['infected_files_count'] = len(scan_results.get('infected_files', []))
                
                # Determinar estado general
                if summary['infected_files_count'] > 0:
                    risk_level = scan_results.get('risk_level', 'low')
                    if risk_level == 'critical':
                        summary['overall_status'] = 'heavily_infected'
                        summary['risk_assessment'] = 'critical'
                    elif risk_level == 'high':
                        summary['overall_status'] = 'infected'
                        summary['risk_assessment'] = 'high'
                    else:
                        summary['overall_status'] = 'lightly_infected'
                        summary['risk_assessment'] = 'medium'
            
            # Análisis de limpieza
            if cleaning_results:
                cleaning_summary = cleaning_results.get('summary', {})
                summary['threats_eliminated'] = cleaning_summary.get('files_quarantined', 0)
                summary['files_restored'] = cleaning_summary.get('files_restored', 0)
                
                # Si se realizó limpieza exitosa
                if summary['threats_eliminated'] > 0:
                    summary['overall_status'] = 'cleaned'
            
            # Generar recomendaciones
            summary['recommended_actions'] = self._generate_recommendations(scan_results, cleaning_results)
            
        except Exception as e:
            self.logger.error(f"Error al generar resumen: {e}")
        
        return summary
    
    def _generate_recommendations(self, scan_results: Dict, cleaning_results: Optional[Dict]) -> List[str]:
        """Generar recomendaciones basadas en los resultados"""
        recommendations = []
        
        try:
            # Análisis de riesgo
            if scan_results and not scan_results.get('error'):
                risk_level = scan_results.get('risk_level', 'low')
                infected_files = len(scan_results.get('infected_files', []))
                
                if risk_level == 'critical' or infected_files > 10:
                    recommendations.append("⚠️  CRÍTICO: El dispositivo estaba gravemente infectado. Se recomienda:")
                    recommendations.append("   - No usar el dispositivo en otros sistemas sin escanear primero")
                    recommendations.append("   - Cambiar contraseñas si se usó en sistemas sensibles")
                    recommendations.append("   - Verificar que el sistema actual no esté comprometido")
                    recommendations.append("   - Considerar formatear completamente el dispositivo")
                
                elif risk_level == 'high' or infected_files > 5:
                    recommendations.append("⚠️  ALTO RIESGO: Se detectaron múltiples amenazas. Recomendaciones:")
                    recommendations.append("   - Escanear regularmente el dispositivo")
                    recommendations.append("   - Evitar usarlo en sistemas críticos")
                    recommendations.append("   - Mantener el software antivirus actualizado")
                
                elif infected_files > 0:
                    recommendations.append("⚡ RIESGO MODERADO: Se encontraron algunas amenazas. Sugerencias:")
                    recommendations.append("   - Realizar escaneos periódicos")
                    recommendations.append("   - Ser cauteloso al compartir el dispositivo")
                    recommendations.append("   - Desactivar la ejecución automática")
                
                else:
                    recommendations.append("✅ LIMPIO: No se detectaron amenazas. Mantener buenas prácticas:")
                    recommendations.append("   - Escanear dispositivos antes de usarlos")
                    recommendations.append("   - Evitar conectar dispositivos de origen desconocido")
                    recommendations.append("   - Mantener el sistema operativo actualizado")
            
            # Recomendaciones generales de seguridad
            recommendations.append("")
            recommendations.append("🔒 RECOMENDACIONES DE SEGURIDAD GENERAL:")
            recommendations.append("   - Desactivar la ejecución automática (AutoRun) en el sistema")
            recommendations.append("   - Usar software antivirus actualizado")
            recommendations.append("   - No abrir archivos desconocidos de dispositivos USB")
            recommendations.append("   - Mantener copias de seguridad importantes")
            recommendations.append("   - Educar a usuarios sobre amenazas de USB")
            
            # Recomendaciones específicas de limpieza
            if cleaning_results:
                errors_count = cleaning_results.get('summary', {}).get('errors_count', 0)
                if errors_count > 0:
                    recommendations.append("")
                    recommendations.append("⚠️  PROBLEMAS EN LIMPIEZA:")
                    recommendations.append(f"   - Se encontraron {errors_count} errores durante la limpieza")
                    recommendations.append("   - Considerar escaneo manual de archivos problemáticos")
                    recommendations.append("   - Verificar integridad de archivos importantes")
            
        except Exception as e:
            self.logger.error(f"Error al generar recomendaciones: {e}")
            recommendations.append("Error al generar recomendaciones")
        
        return recommendations
    
    def _format_size(self, size_bytes: int) -> str:
        """Formatear tamaño de archivo en unidades legibles"""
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
    
    def get_report_history(self, limit: int = 10) -> List[Dict]:
        """
        Obtener historial de reportes generados
        
        Args:
            limit (int): Número máximo de reportes a devolver
            
        Returns:
            List[Dict]: Lista de reportes con información básica
        """
        report_history = []
        
        try:
            # Buscar archivos de reporte
            json_files = list(self.reports_dir.glob("usb_analysis_*.json"))
            txt_files = list(self.reports_dir.glob("usb_analysis_*.txt"))
            
            # Combinar y ordenar por fecha (más recientes primero)
            all_files = json_files + txt_files
            all_files.sort(key=lambda x: x.stat().st_mtime, reverse=True)
            
            # Limitar resultados
            all_files = all_files[:limit]
            
            for file_path in all_files:
                try:
                    stat = file_path.stat()
                    
                    # Extraer información del nombre del archivo
                    filename_parts = file_path.stem.split('_')
                    device_name = filename_parts[2] if len(filename_parts) > 2 else 'unknown'
                    timestamp_str = filename_parts[-1] if len(filename_parts) > 1 else ''
                    
                    # Parsear timestamp
                    try:
                        timestamp = datetime.strptime(timestamp_str, "%Y%m%d_%H%M%S")
                        formatted_date = timestamp.strftime("%Y-%m-%d %H:%M:%S")
                    except ValueError:
                        formatted_date = "Unknown date"
                    
                    report_info = {
                        'filename': file_path.name,
                        'device_name': device_name,
                        'timestamp': formatted_date,
                        'file_size': self._format_size(stat.st_size),
                        'file_type': file_path.suffix[1:],  # Remove leading dot
                        'full_path': str(file_path)
                    }
                    
                    report_history.append(report_info)
                    
                except Exception as e:
                    self.logger.warning(f"Error al procesar archivo de reporte {file_path}: {e}")
            
        except Exception as e:
            self.logger.error(f"Error al obtener historial de reportes: {e}")
        
        return report_history
    
    def delete_old_reports(self, days_old: int = 30) -> Dict:
        """
        Eliminar reportes antiguos
        
        Args:
            days_old (int): Edad en días para considerar reportes antiguos
            
        Returns:
            Dict: Resultado de la operación de limpieza
        """
        result = {'deleted_count': 0, 'freed_space': 0, 'errors': []}
        
        try:
            import time
            
            current_time = time.time()
            seconds_old = days_old * 24 * 60 * 60
            
            # Buscar archivos de reporte
            json_files = list(self.reports_dir.glob("usb_analysis_*.json"))
            txt_files = list(self.reports_dir.glob("usb_analysis_*.txt"))
            all_files = json_files + txt_files
            
            for file_path in all_files:
                try:
                    stat = file_path.stat()
                    file_age = current_time - stat.st_mtime
                    
                    if file_age > seconds_old:
                        file_size = stat.st_size
                        file_path.unlink()
                        
                        result['deleted_count'] += 1
                        result['freed_space'] += file_size
                        
                        self.logger.info(f"Reporte antiguo eliminado: {file_path}")
                        
                except Exception as e:
                    error_msg = f"Error al eliminar {file_path}: {e}"
                    result['errors'].append(error_msg)
                    self.logger.error(error_msg)
            
            result['freed_space_formatted'] = self._format_size(result['freed_space'])
            
        except Exception as e:
            self.logger.error(f"Error al eliminar reportes antiguos: {e}")
            result['errors'].append(f"Error general: {e}")
        
        return result