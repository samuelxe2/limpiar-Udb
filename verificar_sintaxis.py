#!/usr/bin/env python3
"""
Verificación rápida de sintaxis del MalwareScanner
"""

import sys
import os

# Agregar src al path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def test_import():
    """Probar importación del módulo corregido"""
    try:
        print("🔍 Verificando importación del MalwareScanner...")
        from core.malware_scanner import MalwareScanner
        print("✅ Importación exitosa - errores de sintaxis corregidos")

        # Probar inicialización básica
        print("🔧 Probando inicialización...")
        scanner = MalwareScanner()
        print("✅ Inicialización exitosa")

        # Probar un método básico
        print("🧪 Probando método de cálculo de riesgo...")
        threats = [
            {"severity": "high", "type": "test"},
            {"severity": "medium", "type": "test"}
        ]
        risk = scanner._calculate_risk_level(threats)
        print(f"✅ Cálculo de riesgo: {risk}")

        print("\n🎉 ¡Todas las pruebas pasaron! El código está listo.")
        return True

    except SyntaxError as e:
        print(f"❌ Error de sintaxis: {e}")
        return False
    except ImportError as e:
        print(f"❌ Error de importación: {e}")
        return False
    except Exception as e:
        print(f"❌ Error inesperado: {e}")
        return False

if __name__ == "__main__":
    success = test_import()
    print(f"\nResultado: {'ÉXITO' if success else 'FALLÓ'}")
    input("Presiona Enter para continuar...")