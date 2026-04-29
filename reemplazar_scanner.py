#!/usr/bin/env python3
"""
Reemplazar el archivo malware_scanner.py con una versión limpia
"""

import shutil
import os

old_file = r'c:\Users\admin\Downloads\limpiar Udb\src\core\malware_scanner.py'
new_file = r'c:\Users\admin\Downloads\limpiar Udb\src\core\malware_scanner_new.py'
backup_file = r'c:\Users\admin\Downloads\limpiar Udb\src\core\malware_scanner.py.bak'

try:
    # Hacer backup del antiguo
    if os.path.exists(old_file):
        shutil.copy2(old_file, backup_file)
        print(f"✓ Backup creado: {backup_file}")
    
    # Reemplazar
    shutil.copy2(new_file, old_file)
    print(f"✓ Archivo reemplazado: {old_file}")
    
    # Eliminar temporal
    if os.path.exists(new_file):
        os.remove(new_file)
        print(f"✓ Archivo temporal eliminado")
    
    print("\n✅ Reemplazo completado exitosamente")
    
    # Verificar la sintaxis
    import py_compile
    try:
        py_compile.compile(old_file, doraise=True)
        print("✅ El archivo tiene sintaxis válida")
    except Exception as e:
        print(f"⚠️ Error de sintaxis: {e}")

except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()