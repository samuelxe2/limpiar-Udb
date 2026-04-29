#!/usr/bin/env python3
"""
Verificación rápida de sintaxis corregida
"""

import sys
import os

# Agregar src al path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def test_syntax():
    """Probar que la sintaxis esté corregida"""
    try:
        print("🔍 Verificando sintaxis del MalwareScanner...")
        from core.malware_scanner import MalwareScanner
        print("✅ Sintaxis correcta - importación exitosa")

        # Probar inicialización
        scanner = MalwareScanner()
        print("✅ Inicialización exitosa")

        # Probar un método básico
        risk = scanner._calculate_risk_level([{"severity": "high"}])
        print(f"✅ Método de cálculo de riesgo funciona: {risk}")

        return True

    except SyntaxError as e:
        print(f"❌ Error de sintaxis: {e}")
        return False
    except Exception as e:
        print(f"❌ Error: {e}")
        return False

if __name__ == "__main__":
    success = test_syntax()
    print(f"\nResultado: {'ÉXITO' if success else 'FALLÓ'}")
    if success:
        print("🎉 ¡El código está listo para usar!")
    else:
        print("❌ Revisa los errores de sintaxis")
    input("Presiona Enter...")