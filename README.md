# 🛡️ USB Malware Cleaner

> Sistema profesional de limpieza y desinfección de memorias USB

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.7+](https://img.shields.io/badge/python-3.7+-blue.svg)](https://www.python.org/downloads/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)](#)

Sistema de limpieza de memorias USB infectadas con malware, implementado en Python con modo aislado para evitar infección del sistema anfitrión. Detecta automáticamente dispositivos USB, analiza contenido de forma segura y elimina amenazas conocidas.

## ✨ Características

- **🔒 Modo de aislamiento**: Entorno sandbox para análisis seguro sin riesgo de propagación
- **🔍 Detección avanzada**: Análisis de archivos sospechosos usando firmas de malware y heurística
- **🧹 Limpieza inteligente**: Restauración de archivos ocultos y eliminación segura de malware
- **📊 Reportes detallados**: Generación de reportes en JSON y PDF con historial completo
- **⌨️ Interfaz CLI**: Interfaz de línea de comandos intuitiva y fácil de usar
- **🖥️ Multiplataforma**: Compatible con Windows 10+ y Linux
- **📝 Logs completos**: Registro detallado de todas las operaciones realizadas

## 📋 Requisitos

- **Python**: 3.7 o superior
- **Sistema operativo**: Windows 10+ o Linux (Ubuntu 18.04+)
- **Permisos**: Administrador/Root para acceso a dispositivos USB
- **Dependencias**: Ver [requirements.txt](requirements.txt)

## 🚀 Instalación rápida

### Windows

```powershell
# Clonar repositorio
git clone https://github.com/tu-usuario/usb-malware-cleaner.git
cd usb-malware-cleaner

# Instalar dependencias
pip install -r requirements.txt

# Ejecutar como administrador
python main.py
```

### Linux

```bash
# Clonar repositorio
git clone https://github.com/tu-usuario/usb-malware-cleaner.git
cd usb-malware-cleaner

# Instalar dependencias
pip install -r requirements.txt

# Ejecutar con permisos
sudo python main.py
```

## 💡 Ejemplos de uso

```bash
# Escanear todas las USB conectadas
python main.py --scan

# Limpiar malware detectado
python main.py --clean

# Generar reporte detallado
python main.py --report

# Modo sandbox
python main.py --sandbox

# Ver ayuda
python main.py --help
```

## 🏗️ Arquitectura

```
usb-malware-cleaner/
├── main.py                      # Punto de entrada principal
├── src/
│   ├── core/                   # Módulos principales
│   │   ├── usb_detector.py     # Detección de dispositivos
│   │   ├── sandbox_manager.py  # Gestión de entorno aislado
│   │   ├── malware_scanner.py  # Análisis de malware
│   │   ├── cleaner.py          # Motor de limpieza
│   │   └── report_generator.py # Generación de reportes
│   ├── cli/
│   │   └── interface.py        # Interfaz de línea de comandos
│   └── utils/
│       ├── logger.py           # Sistema de logging
│       ├── config.py           # Configuración
│       └── security.py         # Funciones de seguridad
├── signatures/                 # Base de firmas de malware
├── config.json                 # Configuración global
└── requirements.txt            # Dependencias Python
```

## 🔒 Características de seguridad

- ✅ No ejecuta archivos de la USB directamente
- ✅ Opera en modo solo lectura inicialmente
- ✅ Utiliza sandbox para completo aislamiento
- ✅ Registra todas las acciones en logs
- ✅ Valida extensiones peligrosas
- ✅ Verifica integridad de archivos
- ✅ Restauración segura de archivos

## 📊 Reportes generados

Los reportes incluyen:
- Lista de archivos analizados
- Malware detectado
- Acciones realizadas
- Estadísticas de limpieza
- Recomendaciones de seguridad

## 🤝 Contribución

¡Las contribuciones son bienvenidas! Por favor lee [CONTRIBUTING.md](CONTRIBUTING.md) para detalles sobre nuestro código de conducta y proceso de solicitud de cambios.

## 📝 Licencia

Este proyecto está bajo la Licencia MIT - ver archivo [LICENSE](LICENSE) para detalles.

## 👨‍💻 Autor

USB Malware Cleaner Contributors

## ⚠️ Disclaimer

Este software se proporciona "tal cual", sin garantía de ningún tipo. El usuario es responsable de hacer una copia de seguridad de sus datos antes de usar esta herramienta.

## 📮 Soporte

Para reportar problemas o sugerencias, abre un [GitHub Issue](https://github.com/tu-usuario/usb-malware-cleaner/issues).