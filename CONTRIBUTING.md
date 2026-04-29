# Contribuciones

¡Gracias por tu interés en contribuir a USB Malware Cleaner!

## Cómo contribuir

1. **Fork** el repositorio
2. **Crea una rama** para tu feature (`git checkout -b feature/AmazingFeature`)
3. **Commit** tus cambios (`git commit -m 'Add AmazingFeature'`)
4. **Push** a la rama (`git push origin feature/AmazingFeature`)
5. **Abre un Pull Request**

## Estándares de código

- Seguir [PEP 8](https://www.python.org/dev/peps/pep-0008/)
- Comentarios en español
- Documentar funciones con docstrings
- Usar type hints donde sea posible

## Testing

Asegúrate de que el código funcione correctamente antes de hacer push:

```bash
python -m py_compile src/
python main.py --help
```

## Reportar problemas

Al reportar problemas, incluye:
- Sistema operativo
- Versión de Python
- Pasos para reproducir el problema
- Comportamiento esperado vs actual
