#!/usr/bin/env python3
"""
Test para verificar que el UTF-8 encoding está funcionando correctamente
en el sandbox manager cuando copia archivos con caracteres especiales.
"""

import os
import sys
import tempfile
import shutil
from pathlib import Path

# Agregar el directorio src al path
sys.path.insert(0, os.path.abspath('src'))

from core.sandbox_manager import SandboxManager
from utils.logger import setup_logging

def create_test_files():
    """Crear archivos de prueba con caracteres especiales"""
    test_dir = os.path.join(tempfile.gettempdir(), 'utf8_test_source')
    os.makedirs(test_dir, exist_ok=True)
    
    # Archivos con caracteres especiales que causaban problemas
    test_files = [
        'normal_file.txt',
        'archivo_con_espacio.txt',
        'archivo_acentuado_café.txt',
        'USBROOT_HUB&VID8086&PID2939&连接.txt',  # Caracteres chinos
        'emoji_file_❤_TE_AMO_❤.txt',  # Emoji
        'mixed_中文_english_français_español.txt',  # Múltiples idiomas
    ]
    
    for filename in test_files:
        try:
            filepath = os.path.join(test_dir, filename)
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(f"Contenido de: {filename}\n")
                f.write("Línea 2: Prueba de UTF-8\n")
            print(f"✓ Archivo creado: {filename}")
        except Exception as e:
            print(f"✗ Error creando {filename}: {e}")
    
    return test_dir

def test_sandbox_creation(source_dir):
    """Probar la creación del sandbox con archivos UTF-8"""
    print("\n" + "="*60)
    print("PRUEBA: Creando sandbox con archivos UTF-8...")
    print("="*60)
    
    setup_logging(log_level="INFO")
    
    try:
        sandbox_manager = SandboxManager()
        
        print(f"\nDirectorio fuente: {source_dir}")
        print(f"Archivos encontrados:")
        for filename in os.listdir(source_dir):
            print(f"  - {filename}")
        
        # Intentar crear sandbox
        print(f"\nCreando sandbox...")
        sandbox_path = sandbox_manager.create_sandbox(source_dir)
        
        if sandbox_path:
            print(f"✓ Sandbox creado exitosamente: {sandbox_path}")
            
            # Verificar archivos en el sandbox
            sandbox_files = os.path.join(sandbox_path, 'usb_content')
            if os.path.exists(sandbox_files):
                print(f"\nArchivos en sandbox:")
                try:
                    files = os.listdir(sandbox_files)
                    for filename in files:
                        print(f"  - {filename}")
                    print(f"\nTotal de archivos copiados: {len(files)}")
                except Exception as e:
                    print(f"Error listando sandbox: {e}")
            
            # Limpiar
            print(f"\nLimpiando sandbox...")
            sandbox_manager.cleanup_sandbox(sandbox_path)
            print(f"✓ Sandbox limpiado")
            
            return True
        else:
            print(f"✗ No se pudo crear el sandbox")
            return False
            
    except Exception as e:
        print(f"✗ Error en la prueba: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """Función principal"""
    print("\n" + "="*60)
    print("PRUEBA DE UTF-8 ENCODING EN SANDBOX MANAGER")
    print("="*60)
    
    # Crear archivos de prueba
    print("\n[1/3] Creando archivos de prueba con caracteres especiales...")
    test_dir = create_test_files()
    
    # Probar sandbox
    print("\n[2/3] Probando creación de sandbox...")
    success = test_sandbox_creation(test_dir)
    
    # Limpiar
    print("\n[3/3] Limpiando archivos de prueba...")
    try:
        shutil.rmtree(test_dir, ignore_errors=True)
        print(f"✓ Directorio de prueba eliminado")
    except Exception as e:
        print(f"✗ Error limpiando: {e}")
    
    # Resultado
    print("\n" + "="*60)
    if success:
        print("RESULTADO: PRUEBA EXITOSA")
        print("El UTF-8 encoding está funcionando correctamente")
        return 0
    else:
        print("RESULTADO: PRUEBA FALLIDA")
        print("Hay problemas con el UTF-8 encoding")
        return 1

if __name__ == "__main__":
    sys.exit(main())
