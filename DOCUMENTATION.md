# USB Malware Cleaner - Documentación Completa

## 📋 Índice

1. [Descripción General](#descripción-general)
2. [Arquitectura del Sistema](#arquitectura-del-sistema)
3. [Características de Seguridad](#características-de-seguridad)
4. [Instalación](#instalación)
5. [Uso del Sistema](#uso-del-sistema)
6. [Módulos del Sistema](#módulos-del-sistema)
7. [Detección de Malware](#detección-de-malware)
8. [Proceso de Limpieza](#proceso-de-limpieza)
9. [Reportes y Análisis](#reportes-y-análisis)
10. [Configuración](#configuración)
11. [Solución de Problemas](#solución-de-problemas)
12. [Buenas Prácticas](#buenas-prácticas)
13. [Limitaciones](#limitaciones)

## 🔍 Descripción General

USB Malware Cleaner es un sistema de seguridad avanzado diseñado específicamente para detectar, analizar y eliminar malware de dispositivos USB de forma segura. El sistema opera en un entorno aislado (sandbox) para prevenir la infección del sistema anfitrión durante el proceso de análisis y limpieza.

### Características Principales:

- **Modo de aislamiento completo** mediante sandbox
- **Detección multi-nivel** con firmas y análisis heurístico
- **Limpieza automática** de amenazas comunes
- **Restauración de archivos** ocultos por malware
- **Reportes detallados** en JSON y texto plano
- **Interfaz CLI intuitiva** con soporte de colores
- **Multiplataforma** (Windows y Linux)

## 🏗️ Arquitectura del Sistema

### Estructura de Directorios

```
usb-malware-cleaner/
├── main.py                    # Punto de entrada principal
├── config.json               # Configuración del sistema
├── requirements.txt          # Dependencias Python
├── README.md                 # Documentación básica
├── src/                      # Código fuente principal
│   ├── core/                # Módulos principales del sistema
│   │   ├── usb_detector.py      # Detección de dispositivos USB
│   │   ├── sandbox_manager.py   # Gestión de entornos aislados
│   │   ├── malware_scanner.py   # Motor de detección de malware
│   │   ├── cleaner.py           # Módulo de limpieza y restauración
│   │   └── report_generator.py  # Generación de reportes
│   ├── cli/                 # Interfaz de línea de comandos
│   │   └── interface.py         # Interfaz CLI principal
│   └── utils/               # Utilidades y herramientas auxiliares
│       ├── logger.py            # Sistema de logging
│       ├── config.py            # Gestión de configuración
│       └── security.py          # Funciones de seguridad
├── signatures/               # Base de datos de firmas de malware
│   ├── malware_hashes.json      # Hashes conocidos de malware
│   ├── byte_patterns.json       # Patrones de bytes maliciosos
│   └── string_patterns.json     # Patrones de texto malicioso
├── reports/                  # Reportes generados
├── logs/                     # Archivos de log del sistema
└── quarantine/               # Archivos en cuarentena
```

### Flujo de Trabajo

1. **Detección**: El sistema detecta automáticamente dispositivos USB conectados
2. **Aislamiento**: Crea un entorno sandbox aislado para análisis seguro
3. **Análisis**: Escanea archivos utilizando múltiples técnicas de detección
4. **Limpieza**: Elimina amenazas detectadas y restaura archivos dañados
5. **Reporte**: Genera reportes detallados del proceso

## 🔒 Características de Seguridad

### Aislamiento y Sandbox

- **Montaje en modo solo lectura** inicialmente
- **Entorno aislado** con restricciones de ejecución
- **Sin acceso directo** a archivos del sistema
- **Validación de rutas** para prevenir path traversal
- **Eliminación segura** de archivos maliciosos

### Prevención de Ejecución

- **Bloqueo de extensiones peligrosas**: .exe, .bat, .vbs, .ps1, etc.
- **Sin ejecución directa** de archivos USB
- **Análisis estático** sin ejecución de código
- **Validación de firmas** antes del acceso

### Auditoría y Logging

- **Registro completo** de todas las operaciones
- **Logs seguros** con rotación automática
- **Eventos de seguridad** registrados por separado
- **Trazabilidad completa** de acciones realizadas

## 🚀 Instalación

### Requisitos Previos

- **Python 3.7** o superior
- **Permisos de administrador** o root
- **Sistema operativo**: Windows 10+ o Linux

### Pasos de Instalación

1. **Clonar o descargar el proyecto**:
```bash
git clone [URL_DEL_REPOSITORIO]
cd usb-malware-cleaner
```

2. **Instalar dependencias**:
```bash
pip install -r requirements.txt
```

3. **Verificar instalación**:
```bash
python test_system.py
```

4. **Ejecutar el sistema**:
```bash
# Windows (como administrador)
python main.py

# Linux (como root)
sudo python3 main.py
```

## 💻 Uso del Sistema

### Interfaz de Línea de Comandos

El sistema ofrece un menú interactivo con las siguientes opciones:

1. **Escanear dispositivo USB**: Análisis completo con detección de malware
2. **Listar dispositivos USB**: Ver dispositivos conectados actualmente
3. **Ver reportes**: Historial de análisis y reportes generados
4. **Configuración**: Ajustes del sistema
5. **Ayuda**: Información y guía de uso
6. **Salir**: Cerrar el programa

### Ejemplo de Uso Básico

```bash
# Ejecutar el sistema
python main.py

# El sistema mostrará el menú principal
# Seleccionar opción 1 para escanear un dispositivo USB
# Seguir las instrucciones en pantalla
```

### Ejecución Automatizada

Para escaneo automatizado de un dispositivo específico:

```python
from src.core.usb_detector import USBDetector
from src.core.malware_scanner import MalwareScanner
from src.core.sandbox_manager import SandboxManager
from src.core.cleaner import Cleaner
from src.core.report_generator import ReportGenerator

# Inicializar componentes
detector = USBDetector()
scanner = MalwareScanner()
sandbox = SandboxManager()
cleaner = Cleaner()
reporter = ReportGenerator()

# Detectar dispositivos
devices = detector.get_usb_devices()
if devices:
    device = devices[0]  # Primer dispositivo
    
    # Crear sandbox
    sandbox_path = sandbox.create_sandbox(device['mount_point'])
    
    # Escanear
    scan_results = scanner.scan_directory(sandbox_path)
    
    # Limpiar si hay amenazas
    if scan_results['infected_files']:
        cleaning_results = cleaner.clean_device(scan_results)
    
    # Generar reporte
    report_path = reporter.generate_json_report(scan_results, cleaning_results, device)
```

## 🔧 Módulos del Sistema

### USB Detector (`usb_detector.py`)

**Propósito**: Detección y análisis de dispositivos USB conectados

**Características**:
- Detección automática de dispositivos USB
- Identificación de propiedades del dispositivo
- Montaje seguro en modo solo lectura
- Soporte multiplataforma (Windows/Linux)

**Métodos principales**:
- `get_usb_devices()`: Lista dispositivos USB conectados
- `safely_mount_device()`: Monta dispositivo en modo seguro
- `is_removable_device()`: Verifica si es dispositivo removible

### Sandbox Manager (`sandbox_manager.py`)

**Propósito**: Creación y gestión de entornos aislados

**Características**:
- Creación de entornos temporales aislados
- Montaje seguro de dispositivos USB
- Restricciones de seguridad automáticas
- Limpieza completa del entorno

**Métodos principales**:
- `create_sandbox()`: Crea entorno aislado
- `analyze_in_sandbox()`: Analiza archivos en sandbox
- `cleanup_sandbox()`: Limpia entorno después del uso

### Malware Scanner (`malware_scanner.py`)

**Propósito**: Detección de malware mediante múltiples técnicas

**Características**:
- Detección por firmas (hashes, patrones)
- Análisis heurístico de comportamiento
- Detección específica de malware USB
- Análisis de entropía y ofuscación

**Métodos principales**:
- `scan_file()`: Escanea archivo individual
- `scan_directory()`: Escanea directorio completo
- `calculate_entropy()`: Calcula entropía de archivos

### Cleaner (`cleaner.py`)

**Propósito**: Eliminación de malware y restauración de archivos

**Características**:
- Limpieza automática de amenazas detectadas
- Restauración de archivos ocultos por malware
- Gestión de cuarentena segura
- Backup automático antes de limpieza

**Métodos principales**:
- `clean_device()`: Limpieza completa del dispositivo
- `quarantine_file()`: Pone archivos en cuarentena
- `restore_from_quarantine()`: Restaura desde cuarentena

### Report Generator (`report_generator.py`)

**Propósito**: Generación de reportes detallados del análisis

**Características**:
- Reportes en JSON y texto plano
- Información detallada de amenazas
- Recomendaciones de seguridad
- Historial de reportes

**Métodos principales**:
- `generate_json_report()`: Genera reporte JSON
- `generate_text_report()`: Genera reporte de texto
- `get_report_history()`: Obtiene historial de reportes

## 🛡️ Detección de Malware

### Tipos de Malware Detectados

1. **Malware USB Específico**:
   - `autorun.inf` malicioso
   - Accesos directos falsos (.lnk)
   - Archivos con doble extensión
   - Archivos ocultos maliciosos

2. **Malware General**:
   - Ejecutables infectados (.exe, .bat, .vbs, .ps1)
   - Scripts maliciosos
   - Archivos con firmas conocidas
   - Código ofuscado o encriptado

### Técnicas de Detección

1. **Detección por Firmas**:
   - Hashes MD5/SHA256 de archivos conocidos
   - Patrones de bytes específicos
   - Patrones de texto/código

2. **Análisis Heurístico**:
   - Tamaño anormal de archivos
   - Alta entropía (ofuscación)
   - Timestamps sospechosos
   - Extensiones peligrosas

3. **Análisis Específico**:
   - Contenido de autorun.inf
   - Destinos de accesos directos
   - Atributos de archivos ocultos

## 🧹 Proceso de Limpieza

### Fases de Limpieza

1. **Análisis Preliminar**:
   - Identificación de amenazas
   - Evaluación de riesgo
   - Decisión de acción apropiada

2. **Backup de Seguridad**:
   - Copia de seguridad automática
   - Preservación de datos importantes
   - Creación de puntos de restauración

3. **Eliminación de Amenazas**:
   - Cuarentena de archivos maliciosos
   - Eliminación segura de malware
   - Limpieza de archivos del sistema

4. **Restauración**:
   - Recuperación de archivos ocultos
   - Reconstrucción de estructuras dañadas
   - Creación de archivos de sistema seguros

### Acciones de Limpieza

- **Cuarentena**: Archivos maliciosos movidos a cuarentena
- **Renombrado**: Archivos con doble extensión renombrados
- **Reparación**: autorun.inf limpiado de entradas maliciosas
- **Restauración**: Archivos ocultos hechos visibles

## 📊 Reportes y Análisis

### Tipos de Reportes

1. **Reporte JSON**:
   - Estructura completa para procesamiento automático
   - Información detallada de amenazas
   - Metadatos del análisis
   - Datos técnicos completos

2. **Reporte de Texto**:
   - Formato legible para humanos
   - Resumen ejecutivo
   - Recomendaciones de seguridad
   - Historial de acciones

### Contenido de Reportes

- Información del sistema y dispositivo
- Resultados del escaneo con detalles de amenazas
- Acciones de limpieza realizadas
- Recomendaciones de seguridad
- Estadísticas y métricas

### Ejemplo de Reporte

```
================================================================================
           USB MALWARE CLEANER - REPORTE DE ANÁLISIS
================================================================================

INFORMACIÓN DEL SISTEMA
----------------------------------------
Sistema Operativo: Windows 10
Arquitectura: 64bit
Fecha del análisis: 2026-03-14 12:30:45

INFORMACIÓN DEL DISPOSITIVO USB
----------------------------------------
Nombre del volumen: MI_USB
Punto de montaje: E:\
Sistema de archivos: FAT32
Capacidad total: 7.8 GB
Espacio libre: 3.2 GB

RESULTADOS DEL ESCANEO
----------------------------------------
Total de archivos escaneados: 127
Archivos infectados: 3
Total de amenazas encontradas: 5
Nivel de riesgo general: HIGH

ARCHIVOS INFECTADOS DETECTADOS:
------------------------------

Archivo: E:\autorun.inf
  Tamaño: 156 B
  Nivel de riesgo: HIGH
  Amenazas encontradas: 2
    - MALICIOUS_AUTORUN: autorun.inf contiene: Ejecutable en autorun
    - AUTORUN_INF_HEADER: Patrón de bytes detectado: AUTORUN_INF_HEADER

RESULTADOS DE LA LIMPIEZA
----------------------------------------
Total de archivos procesados: 3
Archivos puestos en cuarentena: 3
Archivos restaurados: 2
Errores durante la limpieza: 0
```

## ⚙️ Configuración

### Archivo de Configuración (`config.json`)

```json
{
  "logging": {
    "level": "INFO",
    "max_file_size_mb": 10,
    "backup_count": 5,
    "log_dir": "logs"
  },
  "security": {
    "sandbox_enabled": true,
    "read_only_mount": true,
    "quarantine_enabled": true,
    "auto_clean_low_risk": true,
    "require_confirmation_high_risk": true
  },
  "scanning": {
    "max_file_size_mb": 50,
    "scan_hidden_files": true,
    "scan_system_files": false,
    "heuristic_analysis": true,
    "signature_check": true,
    "hash_check": true
  }
}
```

### Opciones de Configuración

**Logging**:
- `level`: Nivel de detalle (DEBUG, INFO, WARNING, ERROR, CRITICAL)
- `max_file_size_mb`: Tamaño máximo de archivo de log
- `backup_count`: Número de archivos de backup

**Seguridad**:
- `sandbox_enabled`: Habilitar/deshabilitar sandbox
- `read_only_mount`: Montar dispositivos en modo solo lectura
- `quarantine_enabled`: Habilitar cuarentena de archivos
- `auto_clean_low_risk`: Limpiar amenazas de bajo riesgo automáticamente

**Escaneo**:
- `max_file_size_mb`: Tamaño máximo de archivo a escanear
- `scan_hidden_files`: Escanear archivos ocultos
- `heuristic_analysis`: Habilitar análisis heurístico

## 🔧 Solución de Problemas

### Problemas Comunes

1. **"No se detectan dispositivos USB"**:
   - Verificar que el dispositivo esté correctamente conectado
   - Ejecutar con permisos de administrador/root
   - Comprobar que el sistema reconoce el dispositivo

2. **"Error al crear sandbox"**:
   - Verificar espacio disponible en disco
   - Asegurar permisos de escritura en directorio temporal
   - Comprobar que no hay antivirus bloqueando la operación

3. **"Acceso denegado a archivos"**:
   - Ejecutar con permisos elevados
   - Verificar que el dispositivo no esté en uso
   - Desactivar temporalmente el antivirus

### Mensajes de Error

- **"ERROR_EN_ESCANEO"**: Error general durante el escaneo
- **"DISPOSITIVO_NO_ENCONTRADO"**: Dispositivo USB no detectado
- **"SIN_PERMISOS_SUFICIENTES"**: Permisos insuficientes
- **"ERROR_SANDBOW"**: Error en creación de entorno aislado

## ✅ Buenas Prácticas

### Antes de Usar el Sistema

1. **Siempre mantener copias de seguridad** de datos importantes
2. **Actualizar firmas de malware** regularmente
3. **Verificar integridad** del sistema antes del escaneo
4. **Cerrar aplicaciones** que puedan estar usando el dispositivo

### Durante el Uso

1. **No interrumpir** el proceso de escaneo
2. **No desconectar** el dispositivo durante el análisis
3. **Revisar reportes** generados antes de continuar
4. **Mantener el sistema** conectado a energía

### Después de la Limpieza

1. **Verificar funcionamiento** del dispositivo
2. **Actualizar antivirus** del sistema
3. **Cambiar contraseñas** si se detectaron amenazas críticas
4. **Educar a usuarios** sobre amenazas de USB

## ⚠️ Limitaciones

### Limitaciones Técnicas

- **No detecta malware desconocido** completamente
- **No repara daños** causados por malware avanzado
- **No garantiza** eliminación del 100% de amenazas
- **Requiere permisos elevados** para funcionamiento óptimo

### Limitaciones de Seguridad

- **No sustituye** un antivirus completo
- **No protege** contra malware en tiempo real
- **No previene** infecciones futuras
- **No analiza** malware que requiere ejecución

### Requisitos del Sistema

- **Python 3.7+** requerido
- **Permisos de administrador** necesarios
- **Espacio en disco** para sandbox y cuarentena
- **Memoria RAM** suficiente para análisis de archivos grandes

## 📞 Soporte y Contacto

Para reportar problemas, solicitar características o contribuir al proyecto:

- **GitHub Issues**: [URL del repositorio]/issues
- **Email**: soporte@usbmalwarecleaner.com
- **Documentación**: [URL de documentación]

## 📄 Licencia y Aviso Legal

Este software se proporciona "tal cual" sin garantías de ningún tipo. El uso es bajo su propio riesgo. Siempre mantenga copias de seguridad de datos importantes antes de realizar operaciones de limpieza.

**Uso responsable**: Este sistema está diseñado para uso legítimo de seguridad. No debe utilizarse para propósitos maliciosos o ilegales.

---

**Versión**: 1.0.0  
**Última actualización**: Marzo 2026  
**Compatibilidad**: Windows 10+, Linux  
**Requisitos**: Python 3.7+, permisos de administrador