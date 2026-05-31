import os
from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_mysqldb import MySQL
# 🔐 Seguridad: Hashing criptográfico avanzado para contraseñas
from werkzeug.security import generate_password_hash, check_password_hash
# 🔐 Seguridad: Manejo seguro de credenciales mediante variables de entorno
from dotenv import load_dotenv

# Cargar variables desde el archivo .env si existe
load_dotenv()

# Inicialización de la App indicando explícitamente la carpeta de plantillas HTML
app = Flask(__name__, template_folder='templates')

# 🔐 Seguridad: Clave secreta robusta para cifrado de sesiones y mensajes flash
app.secret_key = os.getenv("SECRET_KEY", "clave_ultra_secreta_de_emergencia_2026")

# ---------------------------------------------------------
# CONFIGURACIÓN SEGURA Y EXPERTA DE LA BASE DE DATOS (XAMPP)
# ---------------------------------------------------------
app.config['MYSQL_HOST'] = os.getenv("MYSQL_HOST", "localhost")
app.config['MYSQL_USER'] = os.getenv("MYSQL_USER", "root")
app.config['MYSQL_PASSWORD'] = os.getenv("MYSQL_PASSWORD", "")
app.config['MYSQL_DB'] = os.getenv("MYSQL_DB", "lab02dsa")

# Forzar a que los resultados de las consultas se devuelvan como diccionarios (Código más limpio)
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

mysql = MySQL(app)


# ---------------------------------------------------------
# ENRUTAMIENTO RAÍZ (REDIRECCIÓN)
# ---------------------------------------------------------
@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("home"))
    return redirect(url_for("login"))


# ---------------------------------------------------------
# CONTROLADOR DE LOGIN (AUTENTICACIÓN SEGURA)
# ---------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    # Si ya tiene una sesión activa, lo enviamos al Home directamente
    if "user" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        # Sanitización de entradas (Elimina espacios en blanco accidentales)
        username = request.form.get("username", "").strip()
        password_candidata = request.form.get("password", "")

        # Validación obligatoria en el Servidor
        if not username or not password_candidata:
            flash("Por favor, rellene todos los campos requeridos.", "danger")
            return render_template("login.html")

        try:
            cur = mysql.connection.cursor()
            # 🔐 Parámetro %s previene ataques de Inyección SQL de manera absoluta
            cur.execute("SELECT username, password FROM usuarios WHERE username = %s", (username,))
            usuario_encontrado = cur.fetchone()
            cur.close()

            # Verificación del Hash de manera segura
            if usuario_encontrado:
                password_encriptada = usuario_encontrado['password']
                
                # Comprobación algorítmica segura de Werkzeug (Previene ataques de tiempo)
                if check_password_hash(password_encriptada, password_candidata):
                    session["user"] = username
                    flash("¡Inicio de sesión exitoso! Bienvenido.", "success")
                    return redirect(url_for("home"))

            # 🔐 Mensaje genérico por seguridad: No revela si falló el usuario o la clave
            flash("Usuario o contraseña incorrectos.", "danger")

        except Exception as e:
            print(f"Error crítico en Login: {e}")
            flash("Error de conexión con el servidor de Base de Datos.", "danger")

    return render_template("login.html")


# ---------------------------------------------------------
# CONTROLADOR DE REGISTRO (CON CONTROL DE DUPLICADOS)
# ---------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password_original = request.form.get("password", "")

        if not username or not password_original:
            flash("Todos los campos son obligatorios para el registro.", "danger")
            return render_template("register.html")

        try:
            cur = mysql.connection.cursor()
            
            # 1. Validar explícitamente si el nombre de usuario ya está tomado
            cur.execute("SELECT id FROM usuarios WHERE username = %s", (username,))
            usuario_duplicado = cur.fetchone()

            if usuario_duplicado:
                cur.close()
                flash(f"El nombre de usuario '{username}' ya está registrado. Intente con otro.", "danger")
                return render_template("register.html")

            # 2. Encriptación Hash Irreversible antes de almacenar
            password_encriptada = generate_password_hash(password_original)

            # 3. Inserción limpia y segura
            cur.execute("INSERT INTO usuarios (username, password) VALUES (%s, %s)", (username, password_encriptada))
            
            # Confirmación de cambios (Commit) requerida en transacciones MySQL
            mysql.connection.commit()
            cur.close()

            flash("Registro completado con éxito. Ya puede iniciar sesión.", "success")
            return redirect(url_for("login"))

        except Exception as e:
            print(f"Error crítico en Registro: {e}")
            flash("Ocurrió un error inesperado al procesar el registro.", "danger")

    return render_template("register.html")


# ---------------------------------------------------------
# VISTA PROTEGIDA: DASHBOARD / HOME
# ---------------------------------------------------------
@app.route("/home")
def home():
    # 🔐 Control de Acceso Estricto: Si no hay sesión, rebota al login
    if "user" not in session:
        flash("Acceso denegado. Debe autenticarse primero.", "warning")
        return redirect(url_for("login"))

    # Envía la variable 'user' de sesión de forma segura al HTML
    return render_template("dashboard.html", user=session["user"])


# ---------------------------------------------------------
# CIERRE DE SESIÓN SEGURO (LOGOUT)
# ---------------------------------------------------------
@app.route("/logout")
def logout():
    # Destruye por completo los datos almacenados en la cookie de sesión del navegador
    session.clear()
    flash("Sesión finalizada correctamente de forma segura.", "info")
    return redirect(url_for("login"))


if __name__ == "__main__":
    # Modo debug activado para desarrollo local fluido
    app.run(debug=True)