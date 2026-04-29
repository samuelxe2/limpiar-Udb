@echo off
REM Ejecutar análisis del USB TOSHIBA EXT (F:)

echo ========================================
echo  REPARACION Y ANALISIS DEL USB
echo ========================================
echo.

cd /d "%~dp0"

echo Paso 1: Reparando el malware_scanner.py...
python reemplazar_scanner.py

if %errorlevel% neq 0 (
    echo.
    echo Error durante la reparacion
    pause
    exit /b 1
)

echo.
echo Paso 2: Esperando a que conectes el USB...
echo Asegúrate de que el disco TOSHIBA EXT esté conectado como F:
echo.
pause

echo.
echo Paso 3: Iniciando análisis del disco F:...
echo.

python ejecutar_con_sd.py

if %errorlevel% neq 0 (
    echo.
    echo Error durante el análisis
    pause
    exit /b 1
)

echo.
echo ========================================
echo  ANALISIS COMPLETADO
echo ========================================
echo.
pause