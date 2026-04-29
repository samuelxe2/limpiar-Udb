@echo off
REM Script de Analisis Rapido para SEBASTIANQ
REM Este script ejecuta el analisis completo del disco SEBASTIANQ (F:)

title USB Malware Cleaner - Analisis SEBASTIANQ
color 0A

echo.
echo ================================================================
echo   USB MALWARE CLEANER - ANALISIS COMPLETO
echo   Disco: SEBASTIANQ (F:)
echo ================================================================
echo.

REM Cambiar al directorio del proyecto
cd /d "%~dp0"

REM Verificar existencia del script
if not exist "%~dp0analizar_sebastianq.py" (
    echo ERROR: No se encontró el archivo analizar_sebastianq.py en %~dp0
    echo Asegúrate de ejecutar este archivo desde la carpeta del proyecto.
    pause
    exit /b 1
)

REM Intentar ejecutar con python o py
set "SCRIPT=%~dp0analizar_sebastianq.py"
set "PY_CMD=python"

%PY_CMD% "%SCRIPT%"
if not %ERRORLEVEL% EQU 0 (
    echo "python no funcionó con el archivo, intentando py -3..."
    py -3 "%SCRIPT%"
)

REM Mostrar codigo de salida
echo.
if %ERRORLEVEL% EQU 0 (
    color 02
    echo [OK] Analisis completado exitosamente
) else if %ERRORLEVEL% EQU 2 (
    color 0E
    echo [ADVERTENCIA] Se encontraron amenazas no eliminadas
) else (
    color 0C
    echo [ERROR] El analisis encuentro un error (Codigo: %ERRORLEVEL%)
)

echo.
echo Presione cualquier tecla para salir...
pause >nul
