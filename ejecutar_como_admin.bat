@echo off
REM ============================================================
REM Script: Ejecutar análisis USB como ADMINISTRADOR
REM ============================================================

echo.
echo ========================================
echo Solicitando permisos de administrador...
echo ========================================

REM Verificar si ya se ejecuta como admin
net session >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo.
    echo El script necesita ejecutarse COMO ADMINISTRADOR
    echo.
    echo Reiniciando con permisos elevados...
    echo.
    powershell -Command "Start-Process cmd -ArgumentList '/c %~s0' -Verb RunAs"
    exit /b
)

REM Si llegamos aquí, ya estamos como admin
echo.
echo ✓ EJECUTANDO COMO ADMINISTRADOR
echo.
timeout /t 1 /nobreak

echo.
echo ========================================
echo LIMPIANDO CACHE DE PYTHON
echo ========================================
echo.

REM Eliminar archivos .pyc
for /r %%G in (__pycache__) do (
    if exist "%%G" (
        echo Eliminando cache: %%G
        rmdir /s /q "%%G" 2>nul
    )
)

echo.
echo ========================================
echo LIMPIANDO SANDBOXES ANTERIORES
echo ========================================
echo.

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
echo.
pause
