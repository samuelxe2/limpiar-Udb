# 🚀 USB MALWARE CLEANER - GUÍA DE USO

## Requisitos
- **Windows 10/11** con PowerShell o CMD
- **Python 3.7+** instalado
- **Permisos de Administrador**
- **USB/SD externo** conectado

## ⚡ Inicio Rápido

### Opción 1: PowerShell (RECOMENDADO) ✨
```powershell
# 1. Abre PowerShell como ADMINISTRADOR
#    (Click derecho en PowerShell → Ejecutar como administrador)

# 2. Ejecuta:
cd "C:\Users\admin\Downloads\limpiar Udb"
.\iniciar.ps1
```

### Opción 2: Command Prompt (CMD)
```cmd
# 1. Abre CMD como ADMINISTRADOR
#    (Click derecho en CMD → Ejecutar como administrador)

# 2. Ejecuta:
cd C:\Users\admin\Downloads\limpiar Udb
ejecutar_como_admin.bat
```

### Opción 3: Ejecución Manual
```python
# 1. Abre PowerShell/CMD como ADMINISTRADOR

# 2. Navega al directorio:
cd "C:\Users\admin\Downloads\limpiar Udb"

# 3. Ejecuta directamente:
python analizar_sebastianq.py
```

---

## 📋 Flujo de Ejecución

El script realiza automáticamente:

```
[1/5] Detecta dispositivos USB/SD conectados
      └─ Muestra nombre y capacidad de cada uno
      
[2/5] Solicita selección del dispositivo a analizar
      └─ Puedes analizar uno específico o todos
      
[3/5] Crea entorno aislado (Sandbox)
      └─ Copia o enlaza el contenido de forma segura
      
[4/5] Escanea archivos en busca de malware
      └─ Verifica hashes, patrones y características sospechosas
      
[5/5] Limpia amenazas detectadas
      └─ Pone en cuarentena archivos infectados
      
[6/5] Genera reportes
      └─ JSON y TXT con resultados detallados
```

---

## ✅ Características

- ✓ Detección automática de **cualquier USB/SD** conectado
- ✓ Selección interactiva de dispositivo
- ✓ Análisis con **barras de progreso** visuales
- ✓ Detección de malware por:
  - Hash de firma
  - Patrones de byte
  - Análisis heurístico
  - Verificación de autorun.inf malicioso
- ✓ Cuarentena segura de amenazas
- ✓ Reportes detallados (JSON + TXT)
- ✓ Buen manejo de caracteres especiales en nombres

---

## 🔧 Solución de Problemas

### "Permisos insuficientes"
**Causa**: El script necesita crear symlinks. Requiere admin.
**Solución**: Ejecuta PowerShell/CMD como ADMINISTRADOR

### "No se encuentran dispositivos USB"
**Causa**: USB no reconocido por Windows
**Solución**:
1. Desconecta y vuelve a conectar el USB
2. Abre Administración de discos (diskmgmt.msc)
3. Verifica que el USB sea visible
4. Reinicia e intenta de nuevo

### "Error de escaneo"
**Causa**: Archivos con nombres especiales o permisos
**Solución**: El script usa fallback automático, continúa con análisis directo

### Script se detiene sin iniciar
**Causa**: Posiblemente cache de Python viejo
**Solución**: 
- Los scripts de inicio limpian automáticamente el cache
- Si persiste, ejecuta manualmente:
```powershell
Remove-Item -Path .\src\__pycache__ -Recurse -Force
Remove-Item -Path .\src\core\__pycache__ -Recurse -Force
Remove-Item -Path .\src\cli\__pycache__ -Recurse -Force
Remove-Item -Path .\src\utils\__pycache__ -Recurse -Force
```

---

## 📊 Resultados

Los reportes se guardan en:
- **JSON**: `reports/usb_analysis_[NOMBRE]_[FECHA].json`
- **TXT**: `reports/usb_analysis_[NOMBRE]_[FECHA].txt`

Archivos infectados en cuarentena:
- **Directorio**: `quarantine/[FECHA]_[HORA]/`

---

## 🎯 Recomendaciones

1. **Conecta solo UN USB** la primera vez
2. **Lee los reportes** después del análisis
3. **Respalda datos importantes** antes de análisis de USB conocida como segura
4. **Revisa logs** en `logs/` si hay errores
5. **Ejecuta como ADMINISTRADOR** siempre

---

## 📞 Información de Contacto

Para reportar problemas o sugerencias, contacta al desarrollador.

---

**Última actualización**: 21 de marzo de 2026
