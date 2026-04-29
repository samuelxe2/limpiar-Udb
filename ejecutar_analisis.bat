@echo off
echo ========================================
echo  ANALISIS DE SD EXTERNO
echo ========================================
echo.

cd /d "%~dp0"

echo Ejecutando análisis de SD externo...
python analizar_sebastianq.py

echo.
echo Análisis completado.
pause

if %errorlevel% neq 0 (
    echo.
    echo ❌ ERROR: El MalwareScanner tiene problemas de sintaxis
    echo Revisa los archivos antes de continuar
    pause
    exit /b 1
)

echo.
echo ✅ Sintaxis correcta - El MalwareScanner esta listo
echo.

echo ========================================
echo  ANALISIS DEL DISCO SEBASTIANQ
echo ========================================
echo.

echo Ejecutando analisis completo del disco F: (SEBASTIANQ)...
echo.

python analizar_sebastianq.py

if %errorlevel% neq 0 (
    echo.
    echo ❌ ERROR durante el analisis
    echo Revisa los mensajes de error arriba
) else (
    echo.
    echo ✅ Analisis completado exitosamente
)

echo.
pause