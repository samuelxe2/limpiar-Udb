#!/usr/bin/env python3
"""
Script para limpiar y preparar repositorio para GitHub
Ejecutar desde el directorio raíz del proyecto
"""

import os
import sys
from pathlib import Path
import shutil

def cleanup():
    """Limpiar archivos innecesarios"""
    os.chdir(Path(__file__).parent)
    
    # Archivos a eliminar
    files_to_remove = [
        'analizar_como_admin.ps1',
        'analizar_sebastianq.bat',
        'analizar_sebastianq.py',
        'check_syntax.py',
        'ejecutar_analisis.bat',
        'ejecutar_analisis.ps1',
        'ejecutar_como_admin.bat',
        'ejecutar_con_sd.py',
        'ejecutar_todo.bat',
        'iniciar.ps1',
        'limpiar_y_analizar.bat',
        'prueba_mejoras.py',
        'reemplazar_scanner.py',
        'test_malware_improvements.py',
        'test_syntax.py',
        'test_system.py',
        'test_utf8_fix.bat',
        'test_utf8_fix.py',
        'verificar_sintaxis.py',
        'USB_Malware_Cleaner.spec',
        'cleanup.py'  # Remover script anterior
    ]
    
    # Eliminar archivos
    for file in files_to_remove:
        if os.path.exists(file):
            try:
                os.remove(file)
                print(f"  ✓ {file}")
            except Exception as e:
                print(f"  ✗ {file}: {e}")
    
    # Carpetas a limpiar
    dirs_to_remove = ['build', 'dist', '.venv']
    for dir_name in dirs_to_remove:
        if os.path.exists(dir_name):
            try:
                shutil.rmtree(dir_name)
                print(f"  ✓ {dir_name}/")
            except Exception as e:
                print(f"  ✗ {dir_name}: {e}")
    
    # Limpiar carpetas vacías
    for root, dirs, files in os.walk('.', topdown=False):
        for dir_name in dirs:
            dir_path = os.path.join(root, dir_name)
            if os.path.isdir(dir_path) and not os.listdir(dir_path):
                if not dir_name.startswith('.'):  # No eliminar .git, .github, etc
                    try:
                        os.rmdir(dir_path)
                    except:
                        pass

def main():
    print("\n" + "="*70)
    print("  🧹 USB Malware Cleaner - Preparación para GitHub")
    print("="*70)
    
    print("\n[1/2] Limpiando archivos innecesarios...")
    cleanup()
    
    print("\n✅ Limpieza completada exitosamente")
    print("\n" + "="*70)
    print("  📝 PRÓXIMOS PASOS")
    print("="*70)
    
    print("""
1️⃣  Crea un NUEVO repositorio en GitHub:
   • Nombre: usb-malware-cleaner
   • Privacidad: PUBLIC (Público)
   • NO inicializar con README, .gitignore, ni licencia

2️⃣  En este directorio, ejecuta estos comandos:

   git init
   git add .
   git commit -m "Initial commit: USB Malware Cleaner production ready"
   git branch -M main
   git remote add origin https://github.com/TU_USUARIO/usb-malware-cleaner.git
   git push -u origin main

3️⃣  Reemplaza TU_USUARIO con tu nombre de usuario en GitHub

4️⃣  ¡Listo! Tu repositorio estará disponible en:
   https://github.com/TU_USUARIO/usb-malware-cleaner

📦 Se incluyen en el repositorio:
   ✓ Código fuente limpio (src/)
   ✓ Punto de entrada (main.py)
   ✓ Firmas de malware (signatures/)
   ✓ Dependencias (requirements.txt)
   ✓ Documentación completa
   ✓ Licencia MIT
   ✓ GitHub Actions workflow
   ✓ Guía de contribución

⛔ Se EXCLUYEN (por .gitignore):
   ✗ Carpetas de logs y cuarentena
   ✗ Reportes generados
   ✗ Entorno virtual (.venv)
   ✗ Caché de Python (__pycache__)
   ✗ Archivos compilados

""")

if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        sys.exit(1)
