@echo off
echo ===================================================
echo   Compilando USB Malware Cleaner a Ejecutable (.exe)
echo ===================================================
echo.

REM Eliminar builds anteriores si existen
if exist "build" rmdir /s /q "build"
if exist "dist" rmdir /s /q "dist"
if exist "USB_Malware_Cleaner.spec" del /q "USB_Malware_Cleaner.spec"

echo Iniciando PyInstaller...
REM Se compila a un solo archivo (--onefile)
REM Se incluyen las firmas y la configuración (--add-data)
REM Se usa modo consola (--console) porque es una CLI
python -m PyInstaller --name "USB_Malware_Cleaner" ^
    --onefile ^
    --console ^
    --add-data "signatures;signatures" ^
    --add-data "config.json;." ^
    --clean ^
    main.py

echo.
if exist "dist\USB_Malware_Cleaner.exe" (
    echo ===================================================
    echo   ¡COMPILACION EXITOSA!
    echo   El ejecutable se encuentra en la carpeta: dist\USB_Malware_Cleaner.exe
    echo ===================================================
) else (
    echo ===================================================
    echo   ERROR: No se pudo generar el archivo .exe.
    echo ===================================================
)

