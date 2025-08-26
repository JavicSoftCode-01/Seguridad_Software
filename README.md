# 🔐 Sistema de Autenticación JSC

**Versión:** 2.0.0
**Autor:** JavicSoftCode (JSC)
**Fecha de Actualización:** 2025-08-25

---

## 🚀 Descripción

Este proyecto es un sistema de autenticación de usuarios robusto y seguro, construido desde cero con **HTML5**, **CSS3** y **JavaScript (ES6+)**. La arquitectura sigue los cuatro pilares de la **Programación Orientada a Objetos (POO)** y aplica las mejores prácticas de seguridad para proteger los datos del usuario.

El sistema permite a los usuarios registrarse, iniciar sesión y ver una lista de usuarios registrados. Todos los datos sensibles se manejan con altos estándares de seguridad, incluyendo encriptación y hashing.

## ✨ Características Principales

- **Seguridad Avanzada**:
  - **Encriptación AES-GCM**: Para datos almacenados en `localStorage`.
  - **Hashing SHA-256 con Salt**: Para proteger las contraseñas.
  - **Sanitización de Entradas**: Prevención de ataques XSS.
  - **Rate Limiting**: Mitigación de ataques de fuerza bruta.
  - **Bloqueo de Cuentas**: Tras múltiples intentos de inicio de sesión fallidos.
- **Arquitectura POO**:
  - **Encapsulamiento**: Uso de campos privados (`#`) para proteger el estado interno.
  - **Herencia**: Clases base y especializadas (`BaseEntity`, `BaseValidator`).
  - **Polimorfismo**: Interfaces (`IValidator`, `IStorageStrategy`) para desacoplar componentes.
  - **Abstracción**: Ocultamiento de la complejidad interna a través de APIs claras.
- **Diseño Moderno y Responsivo**:
  - Enfoque **Mobile-First**.
  - Uso de **CSS Grid** y **Flexbox** para layouts adaptables.
  - **Variables CSS** para un temizado consistente.
  - **Animaciones suaves** y transiciones para una mejor experiencia de usuario.
- **Buenas Prácticas**:
  - **Código Limpio (Clean Code)**: Nombres descriptivos y funciones con una única responsabilidad.
  - **Módulos ES6+**: Para una mejor organización del código.
  - **Manejo de Errores Robusto**: Uso de `try-catch` y notificaciones claras.
  - **HTML Semántico y Accesible**: Uso de etiquetas HTML5 apropiadas y atributos ARIA.

## 🛠️ Tecnologías y Versiones

| Tecnología | Versión / Estándar | Propósito |
| :--- | :--- | :--- |
| **HTML** | `HTML5` | Estructura y semántica del contenido. |
| **CSS** | `CSS3` | Estilos, diseño responsivo y animaciones. |
| **JavaScript** | `ECMAScript 6+` | Lógica de la aplicación, POO y seguridad. |
| **Web Crypto API**| `Nativa` | Encriptación (AES-GCM) y hashing (SHA-256). |
| **SweetAlert2** | `v11` | Notificaciones y alertas interactivas. |

---

## 📂 Estructura del Proyecto

El proyecto está organizado de la siguiente manera para mantener una estructura limpia y escalable:

```
/
├── 📄 index.html       # Punto de entrada, estructura principal de la aplicación.
├── 🎨 index.css        # Hoja de estilos principal, diseño y responsividad.
├── 📜 index.js         # Lógica de la aplicación, clases, y manejo de eventos.
├── 📝 README.md        # Documentación del proyecto (este archivo).
```

### Estructura del Código en `index.js`

El archivo `index.js` contiene toda la lógica de la aplicación, organizada en clases y módulos siguiendo los principios de la POO:

- **Interfaces y Clases Abstractas**: `IStorageStrategy`, `IValidator`, `INotifier`, `BaseEntity`.
- **Seguridad**: `SecurityManager` (maneja criptografía y sanitización).
- **Validadores**: `UsernameValidator`, `EmailValidator`, `PasswordValidator`.
- **Almacenamiento**: `LocalStorageStrategy` (implementa `IStorageStrategy` con encriptación).
- **Modelos**: `User` (representa a un usuario y su lógica de negocio).
- **Servicios**: `AuthService` (orquesta la lógica de autenticación).
- **UI**: `NotificationSystem` y `UIManager` (manejan la interfaz y la interacción con el usuario).
- **Verificación**: `IntegrityChecker` (asegura que los componentes críticos de la UI estén presentes).

---

## ⚙️ Instalación

Este proyecto no requiere un servidor o dependencias complejas. Puede ser ejecutado directamente en cualquier navegador web moderno.

### Requisitos

- Un navegador web moderno que soporte **JavaScript ES6+** y la **Web Crypto API** (ej. Chrome, Firefox, Edge, Safari, Brave).
- Conexión a internet (para cargar la librería `SweetAlert2` desde un CDN).

### Pasos para la Instalación

1. **Clonar el repositorio o descargar los archivos:**
   ```bash
   git clone <URL_DEL_REPOSITORIO>
   ```
   O simplemente descarga el ZIP y extráelo.

2. **Navegar al directorio del proyecto:**
   ```bash
   cd Seguridad_Software
   ```

3. **Abrir el archivo `index.html`:**
   Haz doble clic en el archivo `index.html` o ábrelo desde tu navegador.

¡Eso es todo! La aplicación se ejecutará localmente en tu navegador.

---

## 📖 ¿Cómo Usarlo?

La interfaz es intuitiva y está diseñada para ser fácil de usar.

### 1. Registrar un Nuevo Usuario

1. Ve a la pestaña **"Registrarse"**.
2. Completa el formulario con los siguientes datos:
   - **Usuario**: Debe tener entre 3 y 15 caracteres (letras, números, `.` `_` `-`).
   - **Correo Electrónico**: Un correo válido.
   - **Contraseña**: Mínimo 8 caracteres, incluyendo mayúsculas, minúsculas, números y un símbolo.
3. La validación en tiempo real te guiará para asegurar que los datos son correctos.
4. Haz clic en **"Registrarse"**. Si todo es correcto, recibirás una notificación de éxito.

### 2. Iniciar Sesión

1. Ve a la pestaña **"Iniciar Sesión"**.
2. Ingresa tu nombre de usuario y contraseña.
3. Haz clic en **"Iniciar Sesión"**.
4. Si las credenciales son correctas, serás bienvenido al panel de control.

### 3. Panel de Control

Una vez que inicies sesión, podrás ver:
- Un mensaje de bienvenida personalizado.
- Una tabla con todos los usuarios registrados en el sistema.
- Un botón para **"Recargar"** la lista de usuarios.
- Un botón para **"Cerrar Sesión"**.

---

## 🌟 Buenas Prácticas Implementadas

Este proyecto no solo funciona, sino que está construido siguiendo estándares de alta calidad:

- **Principio de Responsabilidad Única (SRP)**: Cada clase tiene un propósito claro y definido.
- **Código Auto-documentado**: El uso de nombres de variables y funciones descriptivos hace que el código sea fácil de entender.
- **Seguridad desde el Diseño**: Las consideraciones de seguridad no son un añadido, sino una parte fundamental de la arquitectura.
- **Experiencia de Usuario (UX)**: Las notificaciones claras, la validación en tiempo real y el diseño responsivo mejoran la interacción del usuario.
- **Degradación Graceful**: La aplicación sigue siendo funcional (aunque con capacidades limitadas) si `localStorage` no está disponible.

---

Realizado con ❤️ por **JavicSoftCode (JSC)**.