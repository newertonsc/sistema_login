from flask import Flask, render_template, request, redirect, url_for, flash, session
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import os

app = Flask(__name__)
app.secret_key = "chave-secreta-muito-segura"  # troque em produção!

DB_NAME = "database.db"


def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    if not os.path.exists(DB_NAME):
        conn = get_db_connection()
        conn.execute("""
            CREATE TABLE usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            );
        """)
        conn.commit()
        conn.close()


@app.route("/")
def index():
    if "user_id" in session:
        return render_template("index.html", username=session.get("username"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password")

        conn = get_db_connection()
        user = conn.execute("SELECT * FROM usuarios WHERE username = ?", (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Login realizado com sucesso!", "success")
            return redirect(url_for("index"))
        else:
            flash("Usuário ou senha inválidos.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Você saiu da sua conta.", "info")
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username").strip()
        email = request.form.get("email").strip()
        password = request.form.get("password")
        confirm_password = request.form.get("confirm_password")

        if not username or not email or not password:
            flash("Preencha todos os campos.", "warning")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("As senhas não conferem.", "warning")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO usuarios (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, password_hash),
            )
            conn.commit()
            flash("Cadastro realizado com sucesso! Faça login.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Usuário ou e-mail já cadastrado.", "danger")
        finally:
            conn.close()

    return render_template("register.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    # Exemplo simples: usuário informa username + nova senha (sem envio de e-mail)
    if request.method == "POST":
        username = request.form.get("username").strip()
        new_password = request.form.get("new_password")
        confirm_password = request.form.get("confirm_password")

        if not username or not new_password:
            flash("Preencha todos os campos.", "warning")
            return redirect(url_for("reset_password"))

        if new_password != confirm_password:
            flash("As senhas não conferem.", "warning")
            return redirect(url_for("reset_password"))

        conn = get_db_connection()
        user = conn.execute("SELECT * FROM usuarios WHERE username = ?", (username,)).fetchone()

        if not user:
            conn.close()
            flash("Usuário não encontrado.", "danger")
            return redirect(url_for("reset_password"))

        new_hash = generate_password_hash(new_password)
        conn.execute("UPDATE usuarios SET password_hash = ? WHERE id = ?", (new_hash, user["id"]))
        conn.commit()
        conn.close()

        flash("Senha alterada com sucesso! Faça login.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html")


# Página inicial simples (após login)
@app.route("/home")
def home():
    if "user_id" not in session:
        flash("Faça login para acessar essa página.", "warning")
        return redirect(url_for("login"))
    return render_template("index.html", username=session.get("username"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)