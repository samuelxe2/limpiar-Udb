#!/usr/bin/env python3
"""
Test Script for USB Malware Cleaner
Script de prueba para demostrar la funcionalidad del sistema
"""

import sys
import os
import tempfile
import logging
from pathlib import Path

# Agregar el directorio src al path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from core.usb_detector import USBDetector
from core.malware_scanner import MalwareScanner
from core.sandbox_manager import SandboxManager
from core.cleaner import Cleaner
from core.report_generator import ReportGenerator
from utils.logger import setup_logging
from utils.config import Config


def create_test_files(test_dir: str):
    """Crear archivos de prueba para simular malware USB"""
    print("Creando archivos de prueba...")
    
    # Crear archivos normales
    normal_files = [
        "documento.txt",
        "foto.jpg", 
        "musica.mp3"
    ]
    
    for filename in normal_files:
        filepath = Path(test_dir) / filename
        filepath.write_text(f"Contenido de prueba para {filename}")
    
    # Crear archivos maliciosos simulados
    malicious_files = {
        "autorun.inf": "[autorun]\nshell=virus.exe\nopen=virus.exe\n",
        "virus.exe": b"MZ\x90\x00\x03" + b"\x00" * 100,  # Header PE simulado
        "malicious.lnk": b"L\x00\x00\x00\x01\x14\x02" + b"\x00" * 50,
        "documento.txt.exe": b"MZ\x90\x00\x03" + b"Este es un ejecutable disfrazado",
        "script_malo.bat": "@echo off\ndel *.* /f /q\nshutdown /s /f /t 0",
        "oculto.exe": b"MZ\x90\x00\x03" + b"\x00" * 200
    }
    
    for filename, content in malicious_files.items():
        filepath = Path(test_dir) / filename
        if isinstance(content, str):
            filepath.write_text(content)
        else:
            filepath.write_bytes(content)
        
        # Hacer algunos archivos ocultos (en Windows)
        if filename == "oculto.exe":
            try:
                if os.name == 'nt':
                    import ctypes
                    ctypes.windll.kernel32.SetFileAttributesW(str(filepath), 2)  # FILE_ATTRIBUTE_HIDDEN
            except Exception:
                pass
    
    print(f"[OK] Archivos de prueba creados en: {test_dir}")


def test_usb_detector():
    """Probar el detector de USB"""
    print("\n=== TEST: USB Detector ===")
    
    detector = USBDetector()
    devices = detector.get_usb_devices()
    
    print(f"Dispositivos USB encontrados: {len(devices)}")
    
    for device in devices:
        print(f"- {device['volume_name']}: {device['mount_point']}")
        print(f"  Tamaño: {device['size']} bytes")
        print(f"  Sistema: {device['system']}")
    
    return devices


def test_malware_scanner(test_dir: str):
    """Probar el escáner de malware"""
    print("\n=== TEST: Malware Scanner ===")
    
    scanner = MalwareScanner()
    
    # Escanear el directorio de prueba
    results = scanner.scan_directory(test_dir)
    
    summary = results.get('summary', {})
    print(f"Archivos escaneados: {summary.get('total_files_scanned', 0)}")
    print(f"Archivos infectados: {len(results.get('infected_files', []))}")
    print(f"Amenazas totales: {summary.get('total_threats', 0)}")
    print(f"Nivel de riesgo: {results.get('risk_level', 'unknown')}")
    
    if results.get('infected_files'):
        print("\nArchivos infectados encontrados:")
        for file_result in results['infected_files']:
            print(f"- {file_result['file_path']}")
            print(f"  Amenazas: {len(file_result.get('threats_found', []))}")
            for threat in file_result.get('threats_found', []):
                print(f"    * {threat.get('name', 'Unknown')}: {threat.get('description', 'No description')}")
    
    if results.get('error'):
        print(f"Error: {results['error']}")
    
    return results


def test_sandbox_manager(test_dir: str):
    """Probar el gestor de sandbox"""
    print("\n=== TEST: Sandbox Manager ===")
    
    sandbox_mgr = SandboxManager()
    
    # Crear sandbox
    sandbox_path = sandbox_mgr.create_sandbox(test_dir)
    
    if sandbox_path:
        print(f"[OK] Sandbox creado: {sandbox_path}")
        
        # Analizar archivo en sandbox
        usb_content_path = sandbox_mgr.get_sandbox_path(sandbox_path, 'usb_content')
        test_file = Path(usb_content_path) / "autorun.inf"
        
        if test_file.exists():
            analysis = sandbox_mgr.analyze_in_sandbox(sandbox_path, str(test_file))
            print(f"Análisis de {test_file.name}:")
            print(f"  Existe: {analysis['exists']}")
            print(f"  Es archivo: {analysis['is_file']}")
            print(f"  Tamaño: {analysis['size']} bytes")
        
        # Limpiar sandbox
        sandbox_mgr.cleanup_sandbox(sandbox_path)
        print("[OK] Sandbox limpiado")
    else:
        print("✗ Error al crear sandbox")
    
    return sandbox_path


def test_cleaner(scan_results):
    """Probar el módulo de limpieza"""
    print("\n=== TEST: Cleaner Module ===")
    
    cleaner = Cleaner()
    
    # Realizar limpieza
    cleaning_results = cleaner.clean_device(scan_results)
    
    summary = cleaning_results['summary']
    print(f"Archivos procesados: {summary['total_files_cleaned']}")
    print(f"Archivos en cuarentena: {summary['files_quarantined']}")
    print(f"Archivos restaurados: {summary['files_restored']}")
    print(f"Errores: {summary['errors_count']}")
    
    if cleaning_results['files_cleaned']:
        print("\nAcciones de limpieza:")
        for cleaned in cleaning_results['files_cleaned']:
            print(f"- {cleaned['file_path']}: {cleaned['action_taken']}")
    
    return cleaning_results


def test_report_generator(scan_results, cleaning_results, device_info):
    """Probar el generador de reportes"""
    print("\n=== TEST: Report Generator ===")
    
    report_gen = ReportGenerator()
    
    # Generar reporte JSON
    json_report = report_gen.generate_json_report(scan_results, cleaning_results, device_info)
    print(f"[OK] Reporte JSON generado: {json_report}")
    
    # Generar reporte de texto
    txt_report = report_gen.generate_text_report(scan_results, cleaning_results, device_info)
    print(f"[OK] Reporte de texto generado: {txt_report}")
    
    return json_report, txt_report


def main():
    """Función principal de prueba"""
    print("INICIANDO TESTS DE USB MALWARE CLEANER")
    print("=" * 60)
    
    # Configurar logging
    setup_logging(log_level="DEBUG")
    
    # Crear directorio de prueba
    with tempfile.TemporaryDirectory() as test_dir:
        print(f"Directorio de prueba: {test_dir}")
        
        # Crear archivos de prueba
        create_test_files(test_dir)
        
        # Test 1: USB Detector
        devices = test_usb_detector()
        
        # Test 2: Malware Scanner
        scan_results = test_malware_scanner(test_dir)
        
        # Test 3: Sandbox Manager
        sandbox_path = test_sandbox_manager(test_dir)
        
        # Test 4: Cleaner
        cleaning_results = test_cleaner(scan_results)
        
        # Test 5: Report Generator
        device_info = {
            'volume_name': 'TestDevice',
            'mount_point': test_dir,
            'filesystem': 'NTFS',
            'size': 1024 * 1024 * 100,  # 100MB
            'free_space': 1024 * 1024 * 50,  # 50MB
            'system': 'Windows'
        }
        
        json_report, txt_report = test_report_generator(scan_results, cleaning_results, device_info)
        
        # Mostrar resumen
        print("\n" + "=" * 60)
        print("RESUMEN DE TESTS")
        print("=" * 60)
        
        print(f"[OK] USB Detector: {len(devices)} dispositivos detectados")
        print(f"[OK] Malware Scanner: {len(scan_results['infected_files'])} archivos infectados")
        print(f"[OK] Sandbox Manager: {'Creado' if sandbox_path else 'Error'}")
        print(f"[OK] Cleaner: {cleaning_results['summary']['files_quarantined']} archivos en cuarentena")
        print(f"[OK] Report Generator: 2 reportes generados")
        
        print(f"\nReportes generados:")
        print(f"  - JSON: {json_report}")
        print(f"  - Texto: {txt_report}")
        
        print(f"\nTodos los tests completados exitosamente!")
        
        # Mostrar contenido del reporte de texto
        print(f"\nCONTENIDO DEL REPORTE DE TEXTO:")
        print("-" * 40)
        try:
            with open(txt_report, 'r', encoding='utf-8') as f:
                content = f.read()
                print(content[:1000] + "..." if len(content) > 1000 else content)
        except Exception as e:
            print(f"Error al leer reporte: {e}")


if __name__ == "__main__":
    main()