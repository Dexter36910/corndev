from flask import Flask, render_template, request, redirect, url_for, flash, session
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "clave_secreta_segura"  # Cámbiala por algo seguro

# ----------------------------
# CONEXIÓN A BASE DE DATOS
# ----------------------------
def get_db_connection():
    conn = sqlite3.connect("usuarios.db")
    conn.row_factory = sqlite3.Row
    return conn

# ----------------------------
# CREAR TABLA SI NO EXISTE
# ----------------------------
def crear_tabla():
    conn = get_db_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

crear_tabla()

# ----------------------------
# RUTA LOGIN (Página principal)
# ----------------------------
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        usuario = request.form["usuario"]
        password = request.form["password"]

        conn = get_db_connection()
        user = conn.execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session["usuario"] = usuario
            flash(f"¡Bienvenido, {usuario}!", "success")
            return redirect(url_for("principal"))
        else:
            flash("Usuario o contraseña incorrectos", "error")

    return render_template("login.html")


# ----------------------------
# RUTA REGISTRO
# ----------------------------
@app.route("/registro", methods=["GET", "POST"])
def registro():
    if request.method == "POST":
        usuario = request.form["usuario"]
        password = request.form["password"]

        conn = get_db_connection()
        existente = conn.execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()

        if existente:
            flash("El usuario ya existe. Elige otro nombre.", "error")
        else:
            # Guardamos la contraseña cifrada
            hashed_password = generate_password_hash(password)
            conn.execute("INSERT INTO usuarios (usuario, password) VALUES (?, ?)",
                         (usuario, hashed_password))
            conn.commit()
            flash("Registro exitoso. Ahora inicia sesión.", "success")
            return redirect(url_for("login"))

        conn.close()

    return render_template("registro.html")


# ----------------------------
# PÁGINA PRINCIPAL
# ----------------------------
@app.route("/principal")
def principal():
    if "usuario" not in session:
        flash("Debes iniciar sesión primero.", "error")
        return redirect(url_for("login"))
    return render_template("principal.html", usuario=session["usuario"])


# ----------------------------
# CERRAR SESIÓN
# ----------------------------
@app.route("/logout")
def logout():
    session.pop("usuario", None)
    flash("Sesión cerrada correctamente.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)

