# Script PowerShell simplificado para análisis USB con permisos elevados
# Ejecutar en PowerShell como administrador

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════════╗"
Write-Host "║   USB MALWARE CLEANER - Script de Inicio                    ║"
Write-Host "║   Limpieza y análisis de dispositivos USB/SD                ║"
Write-Host "╚══════════════════════════════════════════════════════════════╝"
Write-Host ""

# Verificar permisos de administrador
$isAdmin = ([System.Security.Principal.WindowsIdentity]::GetCurrent() | 
           ForEach-Object {(New-Object System.Security.Principal.WindowsPrincipal($_)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)})

if (-not $isAdmin) {
    Write-Host "⚠ Este script requiere permisos de ADMINISTRADOR" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Opción 1: Ejecutar como administrador"
    Write-Host "  • Click derecho en PowerShell → 'Ejecutar como administrador'"
    Write-Host "  • Luego ejecuta: $([System.IO.Path]::GetFileName($MyInvocation.MyCommand.Path))"
    Write-Host ""
    Write-Host "Opción 2: Solicitar elevación automática"
    Write-Host "  • Escribe: Start-Process pwsh -Verb RunAs -ArgumentList `"'-File `$PSCommandPath'`""
    Write-Host ""
    Read-Host "Presiona Enter para salir"
    exit 1
}

Write-Host "✓ Ejecutando con permisos de ADMINISTRADOR" -ForegroundColor Green
Write-Host ""

# Cambiar al directorio del script
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

# Limpieza
Write-Host "Realizando limpieza preventiva..." -ForegroundColor Cyan
Write-Host ""

# 1. Limpiar cache Python
Write-Host "  ► Eliminando cache de Python (__pycache__)..."
$cacheCount = 0
Get-ChildItem -Path . -Filter "__pycache__" -Directory -Recurse -ErrorAction SilentlyContinue |
    ForEach-Object {
        $cacheCount++
        Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
Write-Host "    ✓ Cache Python eliminado ($cacheCount directorios)"

# 2. Limpiar sandboxes
Write-Host "  ► Eliminando sandboxes previos..."
$sandboxCount = 0

$tempPath = $env:TEMP
Get-ChildItem -Path $tempPath -Filter "usb_sandbox_*" -Directory -ErrorAction SilentlyContinue |
    ForEach-Object {
        $sandboxCount++
        Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }

if (Test-Path "build\") {
    Get-ChildItem -Path "build" -Filter "usb_sandbox_*" -Directory -ErrorAction SilentlyContinue |
        ForEach-Object {
            $sandboxCount++
            Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
}

Write-Host "    ✓ Sandboxes eliminados ($sandboxCount directorios)"

Write-Host ""
Write-Host "════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "Iniciando análisis de USB..." -ForegroundColor Green
Write-Host "════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""

# Ejecutar el análisis
$scriptFile = Join-Path -Path $scriptDir -ChildPath 'analizar_sebastianq.py'
if (-Not (Test-Path $scriptFile)) {
    Write-Host "ERROR: No se encuentra el archivo de análisis: $scriptFile" -ForegroundColor Red
    Write-Host "Asegúrate de que el script 'analizar_sebastianq.py' está en: $scriptDir"
    Read-Host "Presiona Enter para salir"
    exit 1
}

# Ejecutar Python con la ruta completa para evitar iniciar desde system32
python $scriptFile

# Pausa final
Write-Host ""
Write-Host "════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Read-Host "Presiona Enter para cerrar"
