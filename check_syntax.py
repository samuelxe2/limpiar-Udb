#!/usr/bin/env python3
"""
Verificar sintaxis del malware_scanner.py
"""

import py_compile
import sys

try:
    py_compile.compile(r'c:\Users\admin\Downloads\limpiar Udb\src\core\malware_scanner.py', doraise=True)
    print("✅ El archivo malware_scanner.py tiene sintaxis válida")
    sys.exit(0)
except py_compile.PyCompileError as e:
    print(f"❌ Error de sintaxis encontrado:")
    print(f"   Archivo: {e.exc_value.filename}")
    print(f"   Línea: {e.exc_value.lineno}")
    print(f"   Texto: {e.exc_value.text}")
    print(f"   Error: {e.exc_value.msg}")
    sys.exit(1)