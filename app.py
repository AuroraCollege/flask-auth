import sqlite3
from flask import Flask, abort, flash, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = "131126"
DB = "users.db"

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con 

with db() as con:
    con.execute(""" 
    CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL, 
    password TEXT NOT NULL,
    role TEXT NOT NULL    
    )""")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        with db() as con:
            con.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                        (username, generate_password_hash(password), "regular"))
        return redirect("/login")
    return render_template("form.html", title="Sign Up")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password"], password):
            session.clear()
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect("/")
        flash("Wrong username or password")
    return render_template("form.html", title = "Log in")

@app.route("/")
def home():
    if "username" not in session:
        return redirect("/login")
    return render_template("home.html")

if __name__ == "__main__":
    app.run()