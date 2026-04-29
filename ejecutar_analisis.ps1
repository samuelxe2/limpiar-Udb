# Script de PowerShell para ejecutar el análisis del USB
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " VERIFICACION Y ANALISIS DEL USB" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Cambiar al directorio del script
Set-Location $PSScriptRoot

Write-Host "Verificando sintaxis del MalwareScanner..." -ForegroundColor Yellow
try {
    & python test_syntax.py
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "❌ ERROR: El MalwareScanner tiene problemas de sintaxis" -ForegroundColor Red
        Write-Host "Revisa los archivos antes de continuar" -ForegroundColor Red
        Read-Host "Presiona Enter para salir"
        exit 1
    }
} catch {
    Write-Host "❌ Error ejecutando Python: $($_.Exception.Message)" -ForegroundColor Red
    Read-Host "Presiona Enter para salir"
    exit 1
}

Write-Host ""
Write-Host "✅ Sintaxis correcta - El MalwareScanner esta listo" -ForegroundColor Green
Write-Host ""

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " ANALISIS DEL DISCO SEBASTIANQ" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "Ejecutando analisis completo del disco F: (SEBASTIANQ)..." -ForegroundColor Yellow
Write-Host ""

try {
    & python analizar_sebastianq.py
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "❌ ERROR durante el analisis" -ForegroundColor Red
        Write-Host "Revisa los mensajes de error arriba" -ForegroundColor Red
    } else {
        Write-Host ""
        Write-Host "✅ Analisis completado exitosamente" -ForegroundColor Green
    }
} catch {
    Write-Host ""
    Write-Host "❌ Error durante la ejecucion: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host ""
Read-Host "Presiona Enter para salir"