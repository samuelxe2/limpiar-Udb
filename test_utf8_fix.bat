@echo off
REM Test UTF-8 Encoding Fix for Sandbox Manager
REM Este script verifica que el UTF-8 encoding funciona correctamente

setlocal enabledelayedexpansion

echo.
echo ========================================================
echo TEST: UTF-8 ENCODING FIX FOR SANDBOX MANAGER
echo ========================================================
echo.

REM Cambiar a directorio UTF-8
chcp 65001 > nul 2>&1

REM Ejecutar la prueba
echo Ejecutando prueba de UTF-8 encoding...
python test_utf8_fix.py

REM Capturar código de salida
set EXIT_CODE=%ERRORLEVEL%

echo.
echo ========================================================
if %EXIT_CODE% equ 0 (
    echo RESULTADO: PRUEBA EXITOSA [0x%EXIT_CODE%]
    echo El UTF-8 encoding está funcionando correctamente
    color 0A
) else (
    echo RESULTADO: PRUEBA FALLIDA [0x%EXIT_CODE%]
    echo Hay problemas con el UTF-8 encoding
    color 0C
)
echo ========================================================
echo.

pause
exit /b %EXIT_CODE%
