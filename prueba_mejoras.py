#!/usr/bin/env python3
"""
Script de Prueba Rápida - Malware Scanner Mejorado
Prueba las nuevas heurísticas sin necesidad de terminal completo
"""

import sys
import os
import tempfile
import logging
from pathlib import Path

# Configurar logging básico
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

# Agregar src al path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def test_improved_scanner():
    """Probar el scanner mejorado con archivos de prueba"""

    print("🛡️  PRUEBA DEL MALWARE SCANNER MEJORADO")
    print("=" * 50)

    try:
        from core.malware_scanner import MalwareScanner
        print("✓ Importación exitosa del MalwareScanner")
    except ImportError as e:
        print(f"✗ Error importando: {e}")
        return False

    # Crear archivos de prueba
    test_dir = Path(tempfile.mkdtemp(prefix="malware_test_"))
    print(f"📁 Creando archivos de prueba en: {test_dir}")

    test_files = []

    # 1. Ejecutable sospechoso (muy pequeño)
    tiny_exe = test_dir / "tiny.exe"
    with open(tiny_exe, 'wb') as f:
        f.write(b'MZ\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' +
                b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' * 2)
    test_files.append(("Ejecutable diminuto", tiny_exe))

    # 2. Batch malicioso
    malicious_bat = test_dir / "setup.bat"
    with open(malicious_bat, 'w') as f:
        f.write('@echo off\n')
        f.write('del /f /q C:\\Windows\\System32\\*.dll\n')
        f.write('net user hacker /add\n')
        f.write('reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v Malware /t REG_SZ /d "C:\\malware.exe"\n')
    test_files.append(("Batch malicioso", malicious_bat))

    # 3. VBS sospechoso
    suspicious_vbs = test_dir / "update.vbs"
    with open(suspicious_vbs, 'w') as f:
        f.write('On Error Resume Next\n')
        f.write('Set objShell = CreateObject("WScript.Shell")\n')
        f.write('objShell.Run "cmd.exe /c net user admin password /add", 0, False\n')
        f.write('Set objFSO = CreateObject("Scripting.FileSystemObject")\n')
        f.write('objFSO.DeleteFile "C:\\important.txt"\n')
    test_files.append(("VBS malicioso", suspicious_vbs))

    # 4. Archivo con nombre sospechoso
    fake_system = test_dir / "svchost.exe"
    with open(fake_system, 'wb') as f:
        f.write(b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\x00\x00\x00\x0e\x1f\xba\x0e\x00\xb4\t\xcd!\xb8\x01L\xcd!This program cannot be run in DOS mode.\r\r\n$\x00\x00\x00\x00\x00\x00\x00')
    test_files.append(("Nombre falso de sistema", fake_system))

    # 5. Archivo con doble extensión
    double_ext = test_dir / "document.txt.exe"
    with open(double_ext, 'wb') as f:
        f.write(b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\x00\x00\x00')
    test_files.append(("Doble extensión", double_ext))

    # 6. Archivo vacío (sospechoso)
    empty_file = test_dir / "empty.exe"
    with open(empty_file, 'wb') as f:
        f.write(b'')  # Archivo completamente vacío
    test_files.append(("Archivo vacío", empty_file))

    # Inicializar scanner
    scanner = MalwareScanner()
    print("🔍 Iniciando análisis con heurísticas mejoradas...")

    total_threats = 0
    detected_files = 0

    for file_name, file_path in test_files:
        print(f"\n📄 Analizando: {file_name}")
        print(f"   Ruta: {file_path}")

        try:
            result = scanner.scan_file(str(file_path))

            threats = result.get('threats_found', [])
            risk_level = result.get('risk_level', 'low')

            if threats:
                detected_files += 1
                total_threats += len(threats)
                print(f"   ⚠️  Amenazas detectadas: {len(threats)} (Riesgo: {risk_level})")

                for threat in threats[:3]:  # Mostrar máximo 3 amenazas
                    print(f"      - {threat['name']}: {threat['description']}")

                if len(threats) > 3:
                    print(f"      ... y {len(threats) - 3} amenazas más")

            else:
                print("   ✅ Sin amenazas detectadas")

        except Exception as e:
            print(f"   ❌ Error analizando: {e}")

    # Limpiar archivos de prueba
    try:
        import shutil
        shutil.rmtree(test_dir, ignore_errors=True)
        print(f"\n🧹 Archivos de prueba limpiados: {test_dir}")
    except Exception:
        pass

    # Resultados finales
    print("\n" + "=" * 50)
    print("📊 RESULTADOS DE LA PRUEBA")
    print("=" * 50)
    print(f"Archivos analizados: {len(test_files)}")
    print(f"Archivos con amenazas: {detected_files}")
    print(f"Total de amenazas detectadas: {total_threats}")

    if detected_files >= 4 and total_threats >= 8:
        print("🎉 ¡ÉXITO! Las heurísticas mejoradas están funcionando perfectamente")
        print("   El sistema detectó múltiples tipos de amenazas sin firmas previas")
        return True
    elif detected_files >= 2:
        print("⚠️  FUNCIONAMIENTO PARCIAL - Se detectaron algunas amenazas")
        return True
    else:
        print("❌ FALLÓ - Las heurísticas necesitan ajustes")
        return False

if __name__ == "__main__":
    try:
        success = test_improved_scanner()
        input("\nPresiona Enter para salir...")
        sys.exit(0 if success else 1)
    except KeyboardInterrupt:
        print("\n\nPrueba cancelada por el usuario")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Error inesperado: {e}")
        import traceback
        traceback.print_exc()
        input("\nPresiona Enter para salir...")
        sys.exit(1)