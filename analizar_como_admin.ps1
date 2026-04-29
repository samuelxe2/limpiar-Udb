# Script PowerShell: Ejecutar análisis USB con permisos de administrador
# Este script solicita permisos elevados automáticamente

param(
    [switch]$SkipCleanup = $false
)

function Test-Admin {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Si no estamos ejecutando como admin, reiniciarse con permisos elevados
if (-not (Test-Admin)) {
    Write-Host "======================================"
    Write-Host "El script necesita permisos de administrador"
    Write-Host "Elevando privilegios..."
    Write-Host "======================================"
    Write-Host ""
    
    $scriptPath = $MyInvocation.MyCommand.Path
    $arguments = "-ExecutionPolicy Bypass -File `"$scriptPath`""
    
    Start-Process -FilePath pwsh -ArgumentList $arguments -Verb RunAs
    exit
}

Write-Host ""
Write-Host "======================================"
Write-Host "✓ Script ejecutando COMO ADMINISTRADOR"
Write-Host "======================================"
Write-Host ""

# Cambiar al directorio del script
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

Write-Host "Limpiando cache de Python..."
Write-Host ""

# Limpiar __pycache__ recursivamente
Get-ChildItem -Path . -Filter "__pycache__" -Directory -Recurse -ErrorAction SilentlyContinue |
    ForEach-Object {
        Write-Host "  Eliminando: $_"
        Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }

if (-not $SkipCleanup) {
    Write-Host ""
    Write-Host "Limpiando sandboxes previos..."
    Write-Host ""
    
    # Limpiar en TEMP
    $tempPath = $env:TEMP
    Get-ChildItem -Path $tempPath -Filter "usb_sandbox_*" -Directory -ErrorAction SilentlyContinue | 
        ForEach-Object {
            Write-Host "  Eliminando: $_"
            Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    
    # Limpiar en directorio build si existe
    if (Test-Path "build") {
        Get-ChildItem -Path "build" -Filter "usb_sandbox_*" -Directory -ErrorAction SilentlyContinue |
            ForEach-Object {
                Write-Host "  Eliminando: $_"
                Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
            }
    }
    
    Write-Host ""
    Start-Sleep -Seconds 2
}

Write-Host "======================================"
Write-Host "Iniciando análisis de USB..."
Write-Host "======================================"
Write-Host ""

# Ejecutar el análisis
python analizar_sebastianq.py

# Pausa final para ver resultados
Write-Host ""
Write-Host "======================================"
Write-Host "Presiona una tecla para salir..."
Write-Host "======================================"
[Console]::ReadKey() | Out-Null
