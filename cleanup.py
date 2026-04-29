#!/usr/bin/env python3
"""Script para limpiar el repositorio de archivos innecesarios"""

import os
import shutil
from pathlib import Path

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
    'USB_Malware_Cleaner.spec'
]

# Carpetas a eliminar
dirs_to_remove = ['build', 'dist', '.venv']

# Cambiar al directorio del proyecto
os.chdir(Path(__file__).parent)

# Eliminar archivos
for file in files_to_remove:
    if os.path.exists(file):
        os.remove(file)
        print(f"✓ Eliminado: {file}")

# Eliminar carpetas
for dir_name in dirs_to_remove:
    if os.path.exists(dir_name):
        shutil.rmtree(dir_name)
        print(f"✓ Carpeta eliminada: {dir_name}")

print("\n✅ Limpieza completada exitosamente")
