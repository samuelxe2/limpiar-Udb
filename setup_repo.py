#!/usr/bin/env python3
"""
Script para inicializar el repositorio Git limpio
"""

import os
import subprocess
from pathlib import Path

def run_command(cmd, description=""):
    """Ejecutar comando y mostrar resultado"""
    print(f"\n{'='*60}")
    if description:
        print(f"📌 {description}")
    print(f"→ {cmd}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.stdout:
        print(result.stdout)
    if result.returncode != 0 and result.stderr:
        print(f"⚠️  {result.stderr}")
    return result.returncode == 0

os.chdir(Path(__file__).parent)

# Archivos a eliminar ANTES de iniciar git
files_to_remove = [
    'analizar_como_admin.ps1', 'analizar_sebastianq.bat', 'analizar_sebastianq.py',
    'check_syntax.py', 'ejecutar_analisis.bat', 'ejecutar_analisis.ps1',
    'ejecutar_como_admin.bat', 'ejecutar_con_sd.py', 'ejecutar_todo.bat',
    'iniciar.ps1', 'limpiar_y_analizar.bat', 'prueba_mejoras.py',
    'reemplazar_scanner.py', 'test_malware_improvements.py', 'test_syntax.py',
    'test_system.py', 'test_utf8_fix.bat', 'test_utf8_fix.py',
    'verificar_sintaxis.py', 'USB_Malware_Cleaner.spec'
]

print("🧹 Limpiando archivos innecesarios...")
import shutil
for file in files_to_remove:
    if os.path.exists(file):
        os.remove(file)
        print(f"  ✓ {file}")

dirs_to_remove = ['build', 'dist', '.venv']
for dir_name in dirs_to_remove:
    if os.path.exists(dir_name):
        shutil.rmtree(dir_name)
        print(f"  ✓ {dir_name}/")

# Limpiar carpetas vacías de logs, quarantine
for root, dirs, files in os.walk('.', topdown=False):
    for dir_name in dirs:
        dir_path = os.path.join(root, dir_name)
        if os.path.exists(dir_path) and not os.listdir(dir_path):
            try:
                os.rmdir(dir_path)
                print(f"  ✓ {dir_path}/")
            except:
                pass

print("\n✅ Limpieza completada")
print("\n" + "="*60)
print("📝 Próximos pasos para GitHub:")
print("="*60)
print(f"""
1. Crear un repositorio vacío en GitHub con el nombre: 'usb-malware-cleaner'

2. Luego ejecutar en este directorio:
   
   git init
   git add .
   git commit -m "Initial commit: USB Malware Cleaner"
   git branch -M main
   git remote add origin https://github.com/TU_USUARIO/usb-malware-cleaner.git
   git push -u origin main

3. Reemplaza TU_USUARIO con tu nombre de usuario en GitHub

Archivos que se subirán al repo:
  ✓ src/           (Código fuente)
  ✓ signatures/    (Firmas de malware)
  ✓ main.py        (Entrada principal)
  ✓ requirements.txt
  ✓ README.md
  ✓ LICENSE        (MIT)
  ✓ CONTRIBUTING.md
  ✓ .gitignore
  ✓ .github/workflows/python-app.yml

Los siguientes directorios se ignorarán (por .gitignore):
  ✗ logs/
  ✗ quarantine/
  ✗ reports/
  ✗ __pycache__/
  ✗ .venv/
  ✗ build/
  ✗ dist/
""")
