@echo off
REM Script para limpiar y preparar el repositorio

cd /d "%~dp0"

echo ========================================
echo  Limpiando archivos innecesarios...
echo ========================================

REM Eliminar archivos de prueba
for %%f in (
    analizar_como_admin.ps1
    analizar_sebastianq.bat
    analizar_sebastianq.py
    check_syntax.py
    ejecutar_analisis.bat
    ejecutar_analisis.ps1
    ejecutar_como_admin.bat
    ejecutar_con_sd.py
    ejecutar_todo.bat
    iniciar.ps1
    limpiar_y_analizar.bat
    prueba_mejoras.py
    reemplazar_scanner.py
    test_malware_improvements.py
    test_syntax.py
    test_system.py
    test_utf8_fix.bat
    test_utf8_fix.py
    verificar_sintaxis.py
    USB_Malware_Cleaner.spec
) do (
    if exist %%f (
        del %%f
        echo [OK] Eliminado: %%f
    )
)

REM Eliminar carpetas
echo.
for %%d in (build dist .venv) do (
    if exist %%d (
        rmdir /s /q %%d
        echo [OK] Carpeta eliminada: %%d
    )
)

echo.
echo ========================================
echo  Inicializando repositorio Git...
echo ========================================
echo.

git init
git add .
git commit -m "Initial commit: USB Malware Cleaner - Production ready"
git branch -M main

echo.
echo ========================================
echo  PROXIMO PASO:
echo ========================================
echo.
echo Crear un repositorio VACIO en GitHub llamado:
echo   "usb-malware-cleaner"
echo.
echo Luego ejecuta estos comandos:
echo.
echo   git remote add origin https://github.com/TU_USUARIO/usb-malware-cleaner.git
echo   git push -u origin main
echo.
echo Reemplaza TU_USUARIO con tu nombre de usuario en GitHub
echo.
pause
