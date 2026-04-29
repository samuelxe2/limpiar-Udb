@echo off
REM ============================================================
REM Script: Limpiar sandboxes y ejecutar análisis de USB
REM ============================================================

echo.
echo ========================================
echo LIMPIANDO SANDBOXES ANTERIORES
echo ========================================

REM Limpiar directorio TEMP de Windows
for /d %%G in ("%TEMP%\usb_sandbox_*") do (
    echo Eliminando: %%G
    rmdir /s /q "%%G" 2>nul
)

REM Limpiar directorio build si existe
if exist "build\" (
    for /d %%G in ("build\usb_sandbox_*") do (
        echo Eliminando: %%G
        rmdir /s /q "%%G" 2>nul
    )
)

REM Pequeña pausa para asegurar limpieza
timeout /t 2 /nobreak

echo.
echo ========================================
echo INICIANDO ANÁLISIS DE USB
echo ========================================
echo.

REM Ejecutar el análisis
python analizar_sebastianq.py

REM Pausa para ver resultados
pause
