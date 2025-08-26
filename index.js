/**
 * Sistema de Autenticación Mejorado
 */

(() => {
  "use strict";

  // ==================== INTERFACES Y CLASES ABSTRACTAS ====================
  
  /**
   * Interfaz para estrategias de almacenamiento
   */
  class IStorageStrategy {
    async save(key, data) { throw new Error("Método abstracto"); }
    async get(key) { throw new Error("Método abstracto"); }
    async delete(key) { throw new Error("Método abstracto"); }
    async clear() { throw new Error("Método abstracto"); }
  }

  /**
   * Interfaz para validadores
   */
  class IValidator {
    validate(value) { throw new Error("Método abstracto"); }
  }

  /**
   * Interfaz para notificaciones
   */
  class INotifier {
    show(type, message, options) { throw new Error("Método abstracto"); }
  }

  // ==================== CLASE BASE PARA ENTIDADES ====================
  
  /**
   * Clase base para todas las entidades del sistema
   */
  class BaseEntity {
    constructor(id) {
      this._id = id;
      this._createdAt = new Date();
      this._updatedAt = new Date();
    }

    get id() { return this._id; }
    get createdAt() { return this._createdAt; }
    get updatedAt() { return this._updatedAt; }

    update() {
      this._updatedAt = new Date();
    }

    toJSON() {
      return {
        id: this._id,
        createdAt: this._createdAt,
        updatedAt: this._updatedAt
      };
    }
  }

  // ==================== SISTEMA DE SEGURIDAD ====================
  
  /**
   * Clase para manejo de criptografía y seguridad
   */
  class SecurityManager {
    static #saltLength = 32;
    static #iterations = 100000;
    static #keyLength = 256;

    /**
     * Genera un salt aleatorio
     */
    static generateSalt() {
      const array = new Uint8Array(this.#saltLength);
      crypto.getRandomValues(array);
      return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
    }

    /**
     * Encripta datos usando AES-GCM
     */
    static async encrypt(data, key) {
      try {
        const encoder = new TextEncoder();
        const dataBuffer = encoder.encode(JSON.stringify(data));
        
        // Generar IV aleatorio
        const iv = crypto.getRandomValues(new Uint8Array(12));
        
        // Generar una clave AES válida de 256 bits desde la clave de texto
        const keyBuffer = encoder.encode(key);
        const hashBuffer = await crypto.subtle.digest('SHA-256', keyBuffer);
        
        // Importar clave AES válida de 256 bits
        const cryptoKey = await crypto.subtle.importKey(
          'raw',
          hashBuffer,
          { name: 'AES-GCM' },
          false,
          ['encrypt']
        );
        
        // Encriptar
        const encrypted = await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv },
          cryptoKey,
          dataBuffer
        );
        
        // Combinar IV + datos encriptados
        // encrypted es un ArrayBuffer, necesitamos convertirlo a Uint8Array
        const encryptedArray = new Uint8Array(encrypted);
        const result = new Uint8Array(iv.length + encryptedArray.length);
        result.set(iv, 0);
        result.set(encryptedArray, iv.length);
        
        return btoa(String.fromCharCode(...result));
      } catch (error) {
        console.error('Error de encriptación:', error);
        throw new Error('Error al encriptar datos');
      }
    }

    /**
     * Desencripta datos usando AES-GCM
     */
    static async decrypt(encryptedData, key) {
      try {
        // Verificar que los datos estén correctamente codificados
        if (!encryptedData || typeof encryptedData !== 'string') {
          return null;
        }

        // Verificar que sea una cadena base64 válida
        try {
          // Intentar decodificar base64
          const decoded = atob(encryptedData);
          if (!decoded || decoded.length === 0) {
            return null;
          }
        } catch (base64Error) {
          // Si no es base64 válido, retornar null para indicar datos no encriptados
          return null;
        }

        const decoder = new TextDecoder();
        const data = Uint8Array.from(atob(encryptedData), c => c.charCodeAt(0));
        
        // Verificar que hay suficientes datos para IV + contenido
        if (data.length < 13) {
          console.warn('Datos encriptados insuficientes para IV + contenido');
          return null;
        }
        
        // Separar IV y datos encriptados
        const iv = data.slice(0, 12);
        const encrypted = data.slice(12);
        
        // Generar la misma clave AES válida de 256 bits
        const encoder = new TextEncoder();
        const keyBuffer = encoder.encode(key);
        const hashBuffer = await crypto.subtle.digest('SHA-256', keyBuffer);
        
        // Importar clave AES válida de 256 bits
        const cryptoKey = await crypto.subtle.importKey(
          'raw',
          hashBuffer,
          { name: 'AES-GCM' },
          false,
          ['decrypt']
        );
        
        // Desencriptar
        const decrypted = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv },
          cryptoKey,
          encrypted
        );
        
        return JSON.parse(decoder.decode(decrypted));
      } catch (error) {
        console.error('Error de desencriptación:', error);
        return null;
      }
    }

    /**
     * Genera hash seguro de contraseña
     */
    static async hashPassword(password, salt = null) {
      try {
        const userSalt = salt || this.generateSalt();
        const encoder = new TextEncoder();
        const data = encoder.encode(password + userSalt);
        
        const hashBuffer = await crypto.subtle.digest('SHA-256', data);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        const hash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        
        return { hash, salt: userSalt };
      } catch (error) {
        console.error('Error al generar hash:', error);
        throw new Error('Error al procesar contraseña');
      }
    }

    /**
     * Verifica contraseña
     */
    static async verifyPassword(password, hash, salt) {
      const { hash: newHash } = await this.hashPassword(password, salt);
      return newHash === hash;
    }

    /**
     * Sanitiza input del usuario
     */
    static sanitizeInput(input) {
      if (typeof input !== 'string') return input;
      
      return input
        .trim()
        .replace(/[<>]/g, '') // Prevenir XSS básico
        .replace(/javascript:/gi, '') // Prevenir JS injection
        .substring(0, 1000); // Limitar longitud
    }
  }

  // ==================== VALIDADORES ====================
  
  /**
   * Validador base abstracto
   */
  class BaseValidator extends IValidator {
    validate(value) {
      throw new Error("Método abstracto");
    }

    static validateRequired(value, fieldName) {
      if (!value || value.trim().length === 0) {
        return { isValid: false, message: `${fieldName} es requerido` };
      }
      return { isValid: true };
    }
  }

  /**
   * Validador de nombre de usuario
   */
  class UsernameValidator extends BaseValidator {
    validate(value) {
      const sanitized = SecurityManager.sanitizeInput(value);
      
      // Validación requerida
      const required = BaseValidator.validateRequired(sanitized, 'Usuario');
      if (!required.isValid) return required;

      // Validación de longitud
      if (sanitized.length < 3) {
        return { isValid: false, message: 'Mínimo 3 caracteres' };
      }
      if (sanitized.length > 15) {
        return { isValid: false, message: 'Máximo 15 caracteres' };
      }

      // Validación de caracteres permitidos
      if (!/^[a-zA-Z0-9._-]+$/.test(sanitized)) {
        return { isValid: false, message: 'Solo letras, números, . _ - permitidos' };
      }

      return { isValid: true, value: sanitized };
    }
  }

  /**
   * Validador de email
   */
  class EmailValidator extends BaseValidator {
    validate(value) {
      const sanitized = SecurityManager.sanitizeInput(value);
      
      // Validación requerida
      const required = BaseValidator.validateRequired(sanitized, 'Correo');
      if (!required.isValid) return required;

      // Validación de formato
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/i;
      if (!emailRegex.test(sanitized)) {
        return { isValid: false, message: 'Dirección de correo inválida' };
      }

      return { isValid: true, value: sanitized };
    }
  }

  /**
   * Validador de contraseña
   */
  class PasswordValidator extends BaseValidator {
    validate(value) {
      if (!value) {
        return { isValid: false, message: 'La contraseña es requerida' };
      }

      const checks = [
        { test: value.length >= 8, message: 'Mínimo 8 caracteres' },
        { test: /[0-9]/.test(value), message: 'Incluir al menos un número' },
        { test: /[A-Z]/.test(value), message: 'Incluir al menos una mayúscula' },
        { test: /[a-z]/.test(value), message: 'Incluir al menos una minúscula' },
        { test: /[^A-Za-z0-9]/.test(value), message: 'Incluir al menos un símbolo' }
      ];

      for (const check of checks) {
        if (!check.test) {
          return { isValid: false, message: check.message };
        }
      }

      return { isValid: true };
    }
  }

  // ==================== ESTRATEGIAS DE ALMACENAMIENTO ====================
  
  /**
   * Estrategia de almacenamiento en localStorage con encriptación
   */
  class LocalStorageStrategy extends IStorageStrategy {
    constructor(encryptionKey = 'default-key') {
      super();
      this.encryptionKey = encryptionKey;
      this.supported = this.#checkSupport();
    }

    #checkSupport() {
      try {
        const testKey = '__test_ls';
        localStorage.setItem(testKey, '1');
        localStorage.removeItem(testKey);
        return true;
      } catch (e) {
        return false;
      }
    }

    async save(key, data) {
      try {
        if (!this.supported) {
          throw new Error('localStorage no soportado');
        }
        
        // Intentar encriptar los datos
        let encrypted;
        try {
          encrypted = await SecurityManager.encrypt(data, this.encryptionKey);
          console.log(`✅ Datos encriptados exitosamente para clave: ${key}`);
        } catch (encryptError) {
          console.warn('⚠️ No se pudo encriptar, guardando sin encriptar:', encryptError.message);
          // Fallback: guardar sin encriptar
          localStorage.setItem(key, JSON.stringify(data));
          console.log(`📝 Datos guardados sin encriptar para clave: ${key}`);
          return true;
        }
        
        localStorage.setItem(key, encrypted);
        return true;
      } catch (error) {
        console.error('Error al guardar en localStorage:', error);
        return false;
      }
    }

    async get(key) {
      try {
        if (!this.supported) {
          throw new Error('localStorage no soportado');
        }
        
        const encrypted = localStorage.getItem(key);
        if (!encrypted) return null;
        
        // Intentar desencriptar
        const decrypted = await SecurityManager.decrypt(encrypted, this.encryptionKey);
        
        // Si la desencriptación falla, intentar parsear como JSON normal
        if (decrypted === null) {
          try {
            return JSON.parse(encrypted);
          } catch (parseError) {
            console.warn('No se pudo parsear como JSON ni desencriptar:', parseError);
            return null;
          }
        }
        
        return decrypted;
      } catch (error) {
        console.error('Error al leer de localStorage:', error);
        return null;
      }
    }

    async delete(key) {
      try {
        if (!this.supported) return false;
        localStorage.removeItem(key);
        return true;
      } catch (error) {
        return false;
      }
    }

    async clear() {
      try {
        if (!this.supported) return false;
        localStorage.clear();
        return true;
      } catch (error) {
        return false;
      }
    }
  }

  // ==================== MODELO DE USUARIO ====================
  
  /**
   * Modelo de usuario con validaciones y seguridad
   */
  class User extends BaseEntity {
    #username;
    #email;
    #passwordHash;
    #salt;
    #lastLogin;
    #loginAttempts;
    #isLocked;

    constructor({ username, email, passwordHash, salt, created_at, created_time }) {
      super(crypto.randomUUID());
      this.#username = username;
      this.#email = email;
      this.#passwordHash = passwordHash;
      this.#salt = salt;
      this.#lastLogin = null;
      this.#loginAttempts = 0;
      this.#isLocked = false;
      this._created_at = created_at;
      this._created_time = created_time;
    }

    // Getters
    get username() { return this.#username; }
    get email() { return this.#email; }
    get passwordHash() { return this.#passwordHash; }
    get salt() { return this.#salt; }
    get lastLogin() { return this.#lastLogin; }
    get isLocked() { return this.#isLocked; }
    get created_at() { return this._created_at; }
    get created_time() { return this._created_time; }

    // Métodos de autenticación
    async verifyPassword(password) {
      if (this.#isLocked) {
        throw new Error('Cuenta bloqueada por múltiples intentos fallidos');
      }
      
      const isValid = await SecurityManager.verifyPassword(password, this.#passwordHash, this.#salt);
      
      if (isValid) {
        this.#loginAttempts = 0;
        this.#lastLogin = new Date();
        this.update();
      } else {
        this.#loginAttempts++;
        if (this.#loginAttempts >= 5) {
          this.#isLocked = true;
          throw new Error('Cuenta bloqueada por múltiples intentos fallidos');
        }
        throw new Error(`Contraseña incorrecta. Intentos restantes: ${5 - this.#loginAttempts}`);
      }
      
      return isValid;
    }

    unlock() {
      this.#isLocked = false;
      this.#loginAttempts = 0;
      this.update();
    }

    toJSON() {
      return {
        ...super.toJSON(),
        username: this.#username,
        email: this.#email,
        passwordHash: this.#passwordHash,
        salt: this.#salt,
        lastLogin: this.#lastLogin,
        created_at: this._created_at,
        created_time: this._created_time
      };
    }
  }

  // ==================== SERVICIO DE AUTENTICACIÓN ====================
  
  /**
   * Servicio de autenticación con rate limiting y seguridad
   */
  class AuthService {
    static #instance = null;
    #storage;
    #users;
    #sessionKey;
    #rateLimiter;

    constructor(storageStrategy) {
      if (AuthService.#instance) {
        return AuthService.#instance;
      }
      
      this.#storage = storageStrategy;
      this.#users = new Map();
      this.#sessionKey = 'auth_session';
      this.#rateLimiter = new Map();
      
      this.#loadUsers();
      AuthService.#instance = this;
    }

    static getInstance() {
      return AuthService.#instance;
    }

    async #loadUsers() {
      try {
        const usersData = await this.#storage.get('auth_users') || [];
        usersData.forEach(userData => {
          const user = new User(userData);
          this.#users.set(user.username.toLowerCase(), user);
        });
      } catch (error) {
        console.error('Error al cargar usuarios:', error);
      }
    }

    async #saveUsers() {
      try {
        const usersArray = Array.from(this.#users.values()).map(user => user.toJSON());
        await this.#storage.save('auth_users', usersArray);
      } catch (error) {
        console.error('Error al guardar usuarios:', error);
      }
    }

    #checkRateLimit(username, action) {
      const key = `${username}_${action}`;
      const now = Date.now();
      const attempts = this.#rateLimiter.get(key) || [];
      
      // Limpiar intentos antiguos (últimos 15 minutos)
      const recentAttempts = attempts.filter(time => now - time < 15 * 60 * 1000);
      
      if (recentAttempts.length >= 10) {
        return false; // Rate limit excedido
      }
      
      recentAttempts.push(now);
      this.#rateLimiter.set(key, recentAttempts);
      return true;
    }

    async register({ username, email, password }) {
      // Validaciones
      const usernameValidator = new UsernameValidator();
      const emailValidator = new EmailValidator();
      const passwordValidator = new PasswordValidator();

      const usernameResult = usernameValidator.validate(username);
      const emailResult = emailValidator.validate(email);
      const passwordResult = passwordValidator.validate(password);

      if (!usernameResult.isValid) throw new Error(usernameResult.message);
      if (!emailResult.isValid) throw new Error(emailResult.message);
      if (!passwordResult.isValid) throw new Error(passwordResult.message);

      // Verificar si el usuario ya existe
      if (this.#users.has(username.toLowerCase())) {
        throw new Error('El nombre de usuario ya existe');
      }
      if (this.findUserByEmail(email)) {
        throw new Error('El email ya está registrado');
      }

      // Generar hash de contraseña
      const { hash, salt } = await SecurityManager.hashPassword(password);
      
      // Crear usuario
      const now = new Date();
      const pad = (n) => String(n).padStart(2, '0');
      const created_at = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
      const created_time = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;

      const user = new User({
        username: usernameResult.value,
        email: emailResult.value,
        passwordHash: hash,
        salt,
        created_at,
        created_time
      });

      this.#users.set(user.username.toLowerCase(), user);
      await this.#saveUsers();
      
      return user;
    }

    async login({ username, password }) {
      // Rate limiting
      if (!this.#checkRateLimit(username, 'login')) {
        throw new Error('Demasiados intentos de login. Intente más tarde.');
      }

      const user = this.findUserByUsername(username);
      if (!user) {
        throw new Error('Usuario no encontrado');
      }

      if (user.isLocked) {
        throw new Error('Cuenta bloqueada. Contacte al administrador.');
      }

      try {
        await user.verifyPassword(password);
        await this.#createSession(user);
        return user;
      } catch (error) {
        throw error;
      }
    }

    async #createSession(user) {
      try {
        const session = {
          username: user.username,
          timestamp: Date.now(),
          token: crypto.randomUUID()
        };
        await this.#storage.save(this.#sessionKey, session);
      } catch (error) {
        console.error('Error al crear sesión:', error);
      }
    }

    logout() {
      try {
        this.#storage.delete(this.#sessionKey);
      } catch (error) {
        console.error('Error al cerrar sesión:', error);
      }
    }

    async getCurrentUser() {
      try {
        const session = await this.#storage.get(this.#sessionKey);
        if (!session) return null;
        
        const user = this.findUserByUsername(session.username);
        if (!user) return null;
        
        return user;
      } catch (error) {
        return null;
      }
    }

    findUserByUsername(username) {
      return this.#users.get(username.toLowerCase()) || null;
    }

    findUserByEmail(email) {
      for (const user of this.#users.values()) {
        if (user.email.toLowerCase() === email.toLowerCase()) {
          return user;
        }
      }
      return null;
    }

    getAllUsers() {
      return Array.from(this.#users.values());
    }

    unlockUser(username) {
      const user = this.findUserByUsername(username);
      if (user) {
        user.unlock();
        this.#saveUsers();
        return true;
      }
      return false;
    }
  }

  // ==================== SISTEMA DE NOTIFICACIONES ====================
  
  /**
   * Sistema de notificaciones mejorado
   */
  class NotificationSystem {
    static #instance = null;

    constructor() {
      if (NotificationSystem.#instance) {
        return NotificationSystem.#instance;
      }
      NotificationSystem.#instance = this;
    }

    static getInstance() {
      if (!NotificationSystem.#instance) {
        NotificationSystem.#instance = new NotificationSystem();
      }
      return NotificationSystem.#instance;
    }

    show(type, message, options = {}) {
      const config = {
        toast: true,
        position: 'top-end',
        timer: 3000,
        showConfirmButton: false,
        ...options
      };

      switch (type) {
        case 'success':
          this.#showSuccess(message, config);
          break;
        case 'error':
          this.#showError(message, config);
          break;
        case 'warning':
          this.#showWarning(message, config);
          break;
        case 'info':
          this.#showInfo(message, config);
          break;
        default:
          this.#showInfo(message, config);
      }
    }

    #showSuccess(message, config) {
      console.log('[ÉXITO]', message);
      if (window.Swal) {
        Swal.fire({
          ...config,
          icon: 'success',
          title: message
        });
      }
    }

    #showError(message, config) {
      console.error('[ERROR]', message);
      if (window.Swal) {
        Swal.fire({
          icon: 'error',
          title: 'Error',
          text: message,
          toast: false,
          showConfirmButton: true
        });
      }
    }

    #showWarning(message, config) {
      console.warn('[ADVERTENCIA]', message);
      if (window.Swal) {
        Swal.fire({
          ...config,
          icon: 'warning',
          title: message
        });
      }
    }

    #showInfo(message, config) {
      console.info('[INFORMACIÓN]', message);
      if (window.Swal) {
        Swal.fire({
          ...config,
          icon: 'info',
          title: message
        });
      }
    }

    async confirm(title, text) {
      if (window.Swal) {
        return Swal.fire({
          title,
          text,
          showCancelButton: true,
          confirmButtonText: 'Sí',
          cancelButtonText: 'No'
        });
      }
      // Fallback si SweetAlert2 no está disponible
      return { isConfirmed: confirm(`${title}\n${text}`) };
    }
  }

  // ==================== GESTOR DE INTERFAZ ====================
  
  /**
   * Gestor de interfaz de usuario mejorado
   */
  class UIManager {
    #authService;
    #notifier;
    #elements;
    #validators;
    #state;

    constructor(authService) {
      this.#authService = authService;
      this.#notifier = NotificationSystem.getInstance();
      this.#elements = this.#getElements();
      this.#validators = this.#getValidators();
      this.#state = {
        currentTab: 'login',
        confirmPasswordTouched: false
      };

      this.#init();
    }

    #getElements() {
      return {
        tabs: {
          login: document.getElementById('tabLogin'),
          register: document.getElementById('tabRegister')
        },
        panes: {
          login: document.getElementById('loginPane'),
          register: document.getElementById('registerPane')
        },
        forms: {
          login: document.getElementById('loginForm'),
          register: document.getElementById('registerForm')
        },
        buttons: {
          toRegister: document.getElementById('toRegister'),
          toLogin: document.getElementById('toLogin'),
          refreshUsers: document.getElementById('refreshUsers')
        },
        feedback: {
          username: document.getElementById('regUsernameFeedback'),
          email: document.getElementById('regEmailFeedback'),
          password: document.getElementById('regPasswordFeedback'),
          confirmPassword: document.getElementById('regConfirmPasswordFeedback')
        },
        other: {
          welcomeText: document.getElementById('welcomeText'),
          dashboard: document.getElementById('dashboard'),
          usersTbody: document.getElementById('usersTbody'),
          emptyHint: document.getElementById('emptyHint'),
          topRightActions: document.getElementById('topRightActions'),
          authCard: document.getElementById('authCard')
        }
      };
    }

    #getValidators() {
      return {
        username: new UsernameValidator(),
        email: new EmailValidator(),
        password: new PasswordValidator()
      };
    }

    #init() {
      try {
        this.#bindEvents();
        this.#renderUI().catch(error => {
          console.error('Error al renderizar UI inicial:', error);
        });
        this.#setupErrorHandling();
      } catch (error) {
        this.#notifier.show('error', 'Error al inicializar la interfaz: ' + error.message);
      }
    }

    #bindEvents() {
      // Tabs
      if (this.#elements.tabs.login) {
        this.#elements.tabs.login.addEventListener('click', (e) => {
            if (e.currentTarget.classList.contains('disabled')) {
                e.preventDefault();
                e.stopPropagation();
                return;
            }
            this.#showTab('login');
        });
      }
      if (this.#elements.tabs.register) {
        this.#elements.tabs.register.addEventListener('click', (e) => {
            if (e.currentTarget.classList.contains('disabled')) {
                e.preventDefault();
                e.stopPropagation();
                return;
            }
            this.#showTab('register');
        });
      }
      if (this.#elements.buttons.toRegister) {
        this.#elements.buttons.toRegister.addEventListener('click', () => this.#showTab('register'));
      }
      if (this.#elements.buttons.toLogin) {
        this.#elements.buttons.toLogin.addEventListener('click', () => this.#showTab('login'));
      }

      // Formularios
      this.#bindFormEvents();
      
      // Botones
      if (this.#elements.buttons.refreshUsers) {
        this.#elements.buttons.refreshUsers.addEventListener('click', () => this.#refreshUsers());
      }
    }

    #bindFormEvents() {
      // Validación en tiempo real del formulario de registro
      this.#setupRealTimeValidation();
      
      // Envío de formularios
      if (this.#elements.forms.register) {
        this.#elements.forms.register.addEventListener('submit', (e) => this.#handleRegister(e));
      }
      if (this.#elements.forms.login) {
        this.#elements.forms.login.addEventListener('submit', (e) => this.#handleLogin(e));
      }
    }

    #setupRealTimeValidation() {
      // Username
      const usernameField = document.getElementById('regUsername');
      if (usernameField) {
        usernameField.addEventListener('input', (e) => {
          this.#validateField('username', e.target.value);
        });
      }

      // Email
      const emailField = document.getElementById('regEmail');
      if (emailField) {
        emailField.addEventListener('input', (e) => {
          this.#validateField('email', e.target.value);
        });
      }

      // Password
      const passwordField = document.getElementById('regPassword');
      if (passwordField) {
        passwordField.addEventListener('input', (e) => {
          this.#validateField('password', e.target.value);
          if (this.#state.confirmPasswordTouched) {
            this.#validateConfirmPassword();
          }
        });
      }

      // Confirm Password
      const confirmPasswordField = document.getElementById('regConfirmPassword');
      if (confirmPasswordField) {
        confirmPasswordField.addEventListener('focus', () => {
          this.#state.confirmPasswordTouched = true;
        });
        confirmPasswordField.addEventListener('input', () => {
          if (this.#state.confirmPasswordTouched) {
            this.#validateConfirmPassword();
          }
        });
      }
    }

    #validateField(fieldType, value) {
      const validator = this.#validators[fieldType];
      const result = validator.validate(value);
      const feedbackElement = this.#elements.feedback[fieldType];
      
      if (feedbackElement) {
        if (result.isValid) {
          feedbackElement.textContent = this.#getSuccessMessage(fieldType);
          feedbackElement.className = 'field-ok';
        } else {
          feedbackElement.textContent = result.message;
          feedbackElement.className = 'form-errors';
        }
      }
    }

    #getSuccessMessage(fieldType) {
      const messages = {
        username: 'Usuario válido',
        email: 'Email válido',
        password: 'Contraseña fuerte'
      };
      return messages[fieldType] || 'Campo válido';
    }

    #validateConfirmPassword() {
      const password = document.getElementById('regPassword')?.value;
      const confirmPassword = document.getElementById('regConfirmPassword')?.value;
      const feedback = this.#elements.feedback.confirmPassword;

      if (!feedback) return;

      if (!confirmPassword) {
        feedback.textContent = '';
        feedback.className = 'help';
        return;
      }

      if (!password) {
        feedback.textContent = 'Primero ingresa una contraseña';
        feedback.className = 'form-errors';
      } else if (password === confirmPassword) {
        feedback.textContent = 'Las contraseñas coinciden';
        feedback.className = 'field-ok';
      } else {
        feedback.textContent = 'Las contraseñas no coinciden';
        feedback.className = 'form-errors';
      }
    }

    async #handleRegister(e) {
      e.preventDefault();
      
      try {
        const formData = this.#getFormData('register');
        
        // Validación final
        if (!this.#validateFormData(formData)) return;

        const user = await this.#authService.register(formData);
        this.#notifier.show('success', 'Usuario registrado exitosamente');
        
        this.#resetForm('register');
        this.#showTab('login');
        this.#renderUsersTable();
        
      } catch (error) {
        this.#notifier.show('error', error.message);
      }
    }

    async #handleLogin(e) {
      e.preventDefault();
      
      try {
        const formData = this.#getFormData('login');
        
        if (!formData.username || !formData.password) {
          this.#notifier.show('warning', 'Proporcione nombre de usuario y contraseña');
          return;
        }

        const user = await this.#authService.login(formData);
        this.#notifier.show('success', `¡Bienvenido ${user.username}!`);
        
        this.#resetForm('login');
        await this.#renderUI();
        
      } catch (error) {
        this.#notifier.show('error', error.message);
      }
    }

    #getFormData(formType) {
      const form = this.#elements.forms[formType];
      if (!form) return {};
      
      const formData = new FormData(form);
      
      return {
        username: formData.get('username')?.trim(),
        email: formData.get('email')?.trim(),
        password: formData.get('password'),
        confirmPassword: formData.get('confirmPassword')
      };
    }

    #validateFormData(data) {
      const validators = {
        username: this.#validators.username,
        email: this.#validators.email,
        password: this.#validators.password
      };

      for (const [field, validator] of Object.entries(validators)) {
        const result = validator.validate(data[field]);
        if (!result.isValid) {
          this.#notifier.show('warning', result.message);
          return false;
        }
      }

      if (data.password !== data.confirmPassword) {
        this.#notifier.show('warning', 'Las contraseñas no coinciden');
        return false;
      }

      return true;
    }

    #resetForm(formType) {
      const form = this.#elements.forms[formType];
      if (form) {
        form.reset();
      }
      
      this.#state.confirmPasswordTouched = false;
      
      // Limpiar feedback
      Object.values(this.#elements.feedback).forEach(element => {
        if (element) {
          element.textContent = '';
          element.className = 'help';
        }
      });
    }

    #showTab(tabName) {
      this.#state.currentTab = tabName;
      
      // Actualizar tabs
      Object.entries(this.#elements.tabs).forEach(([name, element]) => {
        if (element) {
          element.classList.toggle('active', name === tabName);
        }
      });
      
      // Mostrar/ocultar panes
      Object.entries(this.#elements.panes).forEach(([name, element]) => {
        if (element) {
          element.style.display = name === tabName ? '' : 'none';
        }
      });
      
      // Reset estado
      if (tabName === 'register') {
        this.#state.confirmPasswordTouched = false;
        if (this.#elements.feedback.confirmPassword) {
          this.#elements.feedback.confirmPassword.textContent = '';
        }
      }
    }

    async #renderUI() {
      console.log('🔄 Renderizando UI...');
      const currentUser = await this.#authService.getCurrentUser();

      if (currentUser) {
        // Logged in state
        this.#elements.other.authCard.style.display = 'block';
        this.#elements.forms.login.username.disabled = true;
        this.#elements.forms.login.password.disabled = true;
        this.#elements.forms.login.querySelector('button').disabled = true;
        this.#elements.tabs.login.classList.add('disabled');
        this.#elements.tabs.register.classList.add('disabled');
        if (this.#elements.buttons.toRegister) this.#elements.buttons.toRegister.style.pointerEvents = 'none';
        if (this.#elements.buttons.toLogin) this.#elements.buttons.toLogin.style.pointerEvents = 'none';

        this.#elements.other.dashboard.classList.add('active');
        this.#elements.other.welcomeText.textContent = `¡Bienvenido de nuevo, ${currentUser.username}! Has iniciado sesión.`;

      } else {
        // Logged out state
        this.#elements.other.authCard.style.display = 'block';
        this.#elements.forms.login.username.disabled = false;
        this.#elements.forms.login.password.disabled = false;
        this.#elements.forms.login.querySelector('button').disabled = false;
        this.#elements.tabs.login.classList.remove('disabled');
        this.#elements.tabs.register.classList.remove('disabled');
        if (this.#elements.buttons.toRegister) this.#elements.buttons.toRegister.style.pointerEvents = '';
        if (this.#elements.buttons.toLogin) this.#elements.buttons.toLogin.style.pointerEvents = '';

        this.#elements.other.dashboard.classList.remove('active');
        this.#elements.other.welcomeText.textContent = 'Por favor, inicia sesión o regístrate para ver el panel de control.';
        this.#resetForm('login');
        this.#showTab('login');
      }

      await this.#renderTopActions();
      this.#renderUsersTable();
      console.log('✅ UI renderizada completamente');
    }

    async #renderTopActions() {
      const container = this.#elements.other.topRightActions;
      if (!container) {
        console.log('❌ Contenedor topRightActions no encontrado');
        return;
      }
      
      container.innerHTML = '';
      
      const currentUser = await this.#authService.getCurrentUser();
      
      if (!currentUser) {
        // Mostrar botones de login/registro
        const loginBtn = document.createElement('button');
        loginBtn.className = 'btn btn-primary btn-small';
        loginBtn.textContent = 'Iniciar Sesión';
        loginBtn.addEventListener('click', () => {
            this.#elements.other.authCard.style.display = 'block';
            this.#showTab('login');
        });
        
        const registerBtn = document.createElement('button');
        registerBtn.className = 'btn btn-secondary btn-small';
        registerBtn.textContent = 'Registrarse';
        registerBtn.addEventListener('click', () => {
            this.#elements.other.authCard.style.display = 'block';
            this.#showTab('register');
        });
        
        container.appendChild(loginBtn);
        container.appendChild(registerBtn);
      } else {
        // Mostrar usuario y botón de logout
        const userSpan = document.createElement('span');
        userSpan.textContent = `Hola, ${currentUser.username}`;
        userSpan.className = 'muted';
        
        const logoutBtn = document.createElement('button');
        logoutBtn.className = 'logout-btn';
        logoutBtn.textContent = 'Cerrar Sesión';
        logoutBtn.addEventListener('click', () => this.#handleLogout());
        
        container.appendChild(userSpan);
        container.appendChild(logoutBtn);
      }
    }

    async #handleLogout() {
      const result = await this.#notifier.confirm(
        'Cerrar Sesión',
        '¿Estás seguro de que deseas cerrar sesión?'
      );
      
      if (result.isConfirmed) {
        this.#authService.logout();
        this.#notifier.show('success', 'Has cerrado sesión exitosamente');
        await this.#renderUI();
      }
    }

    async #renderWelcome() {
      const currentUser = await this.#authService.getCurrentUser();
      const welcomeText = this.#elements.other.welcomeText;
      const dashboard = this.#elements.other.dashboard;
      
      if (!welcomeText || !dashboard) return;
      
      if (!currentUser) {
        welcomeText.textContent = 'Por favor, inicia sesión o regístrate para ver el panel de control.';
        dashboard.classList.remove('active');
      } else {
        welcomeText.textContent = `¡Bienvenido de nuevo, ${currentUser.username}! Has iniciado sesión.`;
        dashboard.classList.add('active');
      }
    }

    #renderUsersTable() {
      try {
        const users = this.#authService.getAllUsers();
        const tbody = this.#elements.other.usersTbody;
        const emptyHint = this.#elements.other.emptyHint;
        const tableWrap = document.getElementById('usersTableWrap');
        
        if (!tbody || !emptyHint || !tableWrap) return;
        
        tbody.innerHTML = '';
        
        if (!users.length) {
          emptyHint.style.display = '';
          tableWrap.style.display = 'none';
          return;
        }
        
        emptyHint.style.display = 'none';
        tableWrap.style.display = '';
        
        users.forEach(user => {
          const row = this.#createUserRow(user);
          tbody.appendChild(row);
        });
        
      } catch (error) {
        this.#notifier.show('error', 'No se pudo mostrar la tabla de usuarios');
        console.error(error);
      }
    }

    #createUserRow(user) {
      console.log('🔍 Creando fila para usuario:', user);
      console.log('🔍 Datos del usuario:', {
        username: user.username,
        email: user.email,
        created_at: user.created_at,
        created_time: user.created_time
      });
      
      const tr = document.createElement('tr');
      
      const cells = [
        { text: user.username || 'N/A', class: '' },
        { text: user.email || 'N/A', class: '' },
        { text: user.created_at || 'N/A', class: '' },
        { text: user.created_time || 'N/A', class: '' }
      ];
      
      cells.forEach(cellData => {
        const td = document.createElement('td');
        td.textContent = cellData.text;
        if (cellData.class) td.className = cellData.class;
        tr.appendChild(td);
      });
      
      return tr;
    }

    #refreshUsers() {
      this.#renderUsersTable();
      this.#notifier.show('info', 'Lista de usuarios actualizada');
    }

    #setupErrorHandling() {
      window.addEventListener('error', (ev) => {
        this.#notifier.show('error', 'Ha ocurrido un error inesperado. Revise la consola para más detalles.');
        console.error('Evento de error capturado:', ev.error || ev.message || ev);
      });

      window.addEventListener('unhandledrejection', (ev) => {
        this.#notifier.show('error', 'Ha ocurrido un error no manejado. Contacte con el desarrollador.');
        console.error('Rechazo no manejado:', ev.reason);
      });
    }

    async #showDashboard() {
      // Ocultar solo el contenido del formulario, no toda la tarjeta
      const loginPane = document.getElementById('loginPane');
      const registerPane = document.getElementById('registerPane');
      const tabs = document.querySelector('.tabs');
      
      if (loginPane) loginPane.style.display = 'none';
      if (registerPane) registerPane.style.display = 'none';
      if (tabs) tabs.style.display = 'none';
      
      // Ocultar el mensaje de bienvenida inicial
      const welcome = document.getElementById('welcome');
      if (welcome) {
        welcome.style.display = 'none';
      }
      
      // Mostrar el dashboard
      const dashboard = document.getElementById('dashboard');
      if (dashboard) {
        dashboard.classList.add('active');
        // Mover el dashboard más arriba
        dashboard.style.marginTop = '0';
      }
      
      // Mostrar el mensaje de bienvenida personalizado
      const welcomeText = document.getElementById('welcomeText');
      if (welcomeText) {
        const currentUser = await this.#authService.getCurrentUser();
        if (currentUser) {
          welcomeText.textContent = `¡Bienvenido de nuevo, ${currentUser.username}! Has iniciado sesión.`;
        }
      }
    }
  }

  // ==================== VERIFICADOR DE INTEGRIDAD ====================
  
  /**
   * Verificador de integridad de la aplicación
   */
  class IntegrityChecker {
    static #requiredSelectors = [
      '#appContainer',
      '#authCard',
      '#loginForm',
      '#registerForm',
      '#usersTbody'
    ];

    static #requiredGlobals = ['Swal', 'crypto'];

    static verifyAndObserve() {
      try {
        this.#checkRequiredElements();
        this.#setupMutationObserver();
      } catch (error) {
        console.error('El verificador de integridad falló:', error);
      }
    }

    static #checkRequiredElements() {
      const missing = [];
      
      this.#requiredSelectors.forEach(selector => {
        if (!document.querySelector(selector)) {
          missing.push(selector);
        }
      });
      
      this.#requiredGlobals.forEach(global => {
        if (typeof window[global] === 'undefined') {
          missing.push(global + ' (global)');
        }
      });
      
      if (missing.length > 0) {
        const message = 'Componentes requeridos faltantes: ' + missing.join(', ');
        console.warn('[IntegrityChecker] Faltantes:', missing);
        
        if (window.Swal) {
          Swal.fire({
            icon: 'warning',
            title: 'Advertencia de Integridad',
            html: `<p>Faltan componentes requeridos que pueden afectar la funcionalidad.</p>
                   <pre style="text-align:left;background:#0b1220;padding:10px;border-radius:8px;color:#e6eef8">${missing.join('\n')}</pre>`,
            confirmButtonText: 'Cerrar'
          });
        }
      }
    }

    static #setupMutationObserver() {
      const container = document.getElementById('appContainer');
      if (!container) return;
      
      const observer = new MutationObserver((mutations) => {
        mutations.forEach(mutation => {
          if (mutation.type === 'childList' && mutation.removedNodes.length > 0) {
            mutation.removedNodes.forEach(node => {
              if (node.id && this.#requiredSelectors.includes('#' + node.id)) {
                console.warn('[IntegrityChecker] Nodo eliminado:', node.id);
              }
            });
          }
        });
      });
      
      observer.observe(container.parentNode || document.body, {
        childList: true,
        subtree: true
      });
    }
  }

  // ==================== INICIALIZACIÓN ====================
  
  /**
   * Función de inicialización principal
   */
  function bootstrap() {
    try {
      // Verificar integridad
      IntegrityChecker.verifyAndObserve();
      
      // Crear estrategia de almacenamiento
      const storage = new LocalStorageStrategy('secure-auth-key');
      
      if (!storage.supported) {
        console.warn('localStorage no disponible. La aplicación funcionará con capacidades limitadas.');
      }
      
      // Crear servicio de autenticación
      const authService = new AuthService(storage);
      
      // Crear gestor de interfaz
      const uiManager = new UIManager(authService);
      
      // Exponer para depuración
      window.__Auth = {
        auth: authService,
        ui: uiManager,
        notifier: NotificationSystem.getInstance(),
        validators: {
          username: new UsernameValidator(),
          email: new EmailValidator(),
          password: new PasswordValidator()
        }
      };
      
      console.log('[Auth] Sistema inicializado correctamente. Expuesto en window.__Auth para depuración.');
      
    } catch (error) {
      console.error('Error al inicializar la aplicación:', error);
      
      if (window.Swal) {
        Swal.fire({
          icon: 'error',
          title: 'Error de Inicialización',
          text: 'La aplicación no pudo inicializarse correctamente.',
          confirmButtonText: 'Aceptar'
        });
      }
    }
  }

  // Inicializar cuando el DOM esté listo
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap);
  } else {
    bootstrap();
  }

})();
