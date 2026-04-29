# 🚀 Guía de Despliegue a GitHub

Sigue estos pasos para subir tu proyecto a un repositorio público en GitHub.

## ✅ Paso 1: Preparar el proyecto

Ejecuta este comando en el directorio del proyecto para limpiar archivos innecesarios:

```bash
python prepare_github.py
```

Este script eliminará:
- Archivos de prueba y scripts temporales
- Carpetas de compilación (`build/`, `dist/`)
- Entornos virtuales (`.venv/`)

## 🔐 Paso 2: Crear repositorio en GitHub

1. Ve a [GitHub.com](https://github.com)
2. Haz login en tu cuenta
3. Haz clic en el **+** en la esquina superior derecha
4. Selecciona **"New repository"**
5. Completa los siguientes campos:

   | Campo | Valor |
   |-------|-------|
   | Repository name | `usb-malware-cleaner` |
   | Description | `Sistema de limpieza de USB infectadas con malware` |
   | Privacy | **Public** ✓ |
   | Initialize | Dejar todo desmarcado ⚪ |

6. Haz clic en **"Create repository"**

## 💻 Paso 3: Subir el código

Copia y ejecuta **EXACTAMENTE** estos comandos en el directorio del proyecto:

```bash
# Inicializar repositorio local
git init

# Agregar todos los archivos
git add .

# Crear primer commit
git commit -m "Initial commit: USB Malware Cleaner production ready"

# Cambiar rama a main (si aún no lo está)
git branch -M main

# Agregar repositorio remoto
# ⚠️ REEMPLAZA tu_usuario CON TU NOMBRE DE USUARIO EN GITHUB
git remote add origin https://github.com/tu_usuario/usb-malware-cleaner.git

# Subir el código
git push -u origin main
```

### 🔑 Parámetro importante
`tu_usuario` → Tu nombre de usuario en GitHub

Ejemplo:
```bash
git remote add origin https://github.com/juan123/usb-malware-cleaner.git
```

## 🎉 Paso 4: Verificar

1. Visita tu repositorio: `https://github.com/tu_usuario/usb-malware-cleaner`
2. Verifica que los archivos estén presentes
3. Comprueba que el README se muestra correctamente
4. Confirma que LICENSE y CONTRIBUTING.md están disponibles

## 📊 Estructura del repositorio

Tu repositorio contará con:

```
usb-malware-cleaner/
├── README.md              ← Documentación principal
├── LICENSE                ← Licencia MIT
├── CONTRIBUTING.md        ← Guía de contribución
├── requirements.txt       ← Dependencias
├── config.json           ← Configuración
├── main.py              ← Punto de entrada
├── src/                 ← Código fuente
├── signatures/          ← Firmas de malware
└── .github/
    └── workflows/       ← GitHub Actions
```

## 🔄 Próximas actualizaciones

Para subir cambios futuros, usa:

```bash
# Realizar cambios en los archivos...

# Preparar cambios
git add .

# Crear commit con mensaje descriptivo
git commit -m "Descripción de los cambios"

# Subir a GitHub
git push
```

## ⚠️ Solución de problemas

### Error: "fatal: remote origin already exists"

Elimina la configuración anterior:
```bash
git remote remove origin
git remote add origin https://github.com/tu_usuario/usb-malware-cleaner.git
```

### Error: "Please tell me who you are"

Configura tu identidad Git:
```bash
git config --global user.email "tu@email.com"
git config --global user.name "Tu Nombre"
```

### Error: "Permission denied (publickey)"

Necesitas configurar SSH o usar token de acceso:
```bash
# Usar HTTPS (más simple)
git remote set-url origin https://github.com/tu_usuario/usb-malware-cleaner.git

# O configurar SSH (avanzado)
# Ver: https://docs.github.com/es/authentication/connecting-to-github-with-ssh
```

## 📚 Recursos adicionales

- [Documentación de Git](https://git-scm.com/doc)
- [Ayuda de GitHub](https://docs.github.com/es)
- [Crear token de acceso GitHub](https://docs.github.com/es/authentication/keeping-your-account-and-data-secure/creating-a-personal-access-token)

---

**¿Necesitas ayuda?** Crea un issue en el repositorio con tu pregunta.
