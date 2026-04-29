#!/usr/bin/env python3
"""
Ejecutar análisis del USB TOSHIBA EXT (F:)
"""

import os
import sys

# Cambiar al directorio del script
os.chdir(r'c:\Users\admin\Downloads\limpiar Udb')

# Agregar al path
sys.path.insert(0, 'src')

if __name__ == "__main__":
    from core.usb_detector import USBDetector
    from core.sandbox_manager import SandboxManager
    from core.malware_scanner import MalwareScanner
    from core.cleaner import Cleaner
    from core.report_generator import ReportGenerator
    from utils.logger import setup_logging
    from utils.config import Config
    
    setup_logging(log_level="INFO")
    
    print("\n" + "="*70)
    print("  USB MALWARE CLEANER - ANALISIS DEL DISCO TOSHIBA EXT (F:)")
    print("="*70 + "\n")
    
    config = Config()
    scanner = MalwareScanner(signatures_dir="signatures", config=config)
    cleaner = Cleaner()
    report_generator = ReportGenerator()
    
    # Analizar disco F:
    drive_path = "F:\\"
    
    if not os.path.exists(drive_path):
        print(f"❌ ERROR: No se encontró el disco {drive_path}")
        print("Asegúrate de conectar el USB TOSHIBA EXT")
        sys.exit(1)
    
    print(f"✅ Disco detectado: {drive_path}")
    print(f"   Capacidad total: {os.path.getsize(drive_path + 'nul') if os.path.exists(drive_path + 'nul') else 'N/A'}")
    
    print("\n[1/3] Escaneando disco en busca de malware...")
    results = scanner.scan_directory(drive_path)
    
    print(f"\n[2/3] Resultados del escaneo:")
    print(f"   Archivos escaneados: {results['total_files_scanned']}")
    print(f"   Amenazas encontradas: {results['summary']['total_threats']}")
    print(f"   Archivos infectados: {len(results['infected_files'])}")
    print(f"   Nivel de riesgo general: {results['risk_level'].upper()}")
    
    if results['infected_files']:
        print(f"\n   Archivos con amenazas detectadas:")
        for infected in results['infected_files'][:10]:  # Mostrar máximo 10
            print(f"   - {infected['file_path']}: {len(infected['threats_found'])} amenazas")
    
    print("\n[3/3] Generando reporte...")
    report_path = report_generator.generate_text_report(results, output_dir="reports")
    print(f"   Reporte guardado en: {report_path}")
    
    # Preguntar si desea limpiar
    if results['infected_files']:
        print(f"\n⚠️  Se detectaron {len(results['infected_files'])} archivos infectados")
        response = input("¿Deseas limpiar el disco? (s/n): ").strip().lower()
        
        if response == 's':
            print("\n🧹 Limpiando disco...")
            for infected_file in results['infected_files']:
                try:
                    file_path = infected_file['file_path']
                    cleaner.clean_file(file_path)
                    print(f"   ✓ Limpiado: {file_path}")
                except Exception as e:
                    print(f"   ✗ Error limpiando {file_path}: {e}")
            
            print("\n✅ Limpieza completada")
        else:
            print("\n⏭️  No se realizó la limpieza")
    else:
        print("\n✅ No se detectaron amenazas - El disco parece limpio")
    
    print("\n" + "="*70)
    print("  ANÁLISIS COMPLETADO")
    print("="*70)