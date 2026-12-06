import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)

DATABASE_PATH = os.environ["APP_DATABASE_PATH"]


def get_connection():
    return sqlite3.connect(DATABASE_PATH)


@app.route("/user")
def lookup_user():
    uid = request.args.get("id", "")
    if not uid.isdigit():
        return {"error": "id must be numeric"}, 400
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT name, email FROM users WHERE id = ?", (uid,))
    return {"rows": cur.fetchall()}


@app.route("/search")
def search_users():
    term = request.args.get("q", "")
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT name FROM users WHERE name LIKE ?", (f"%{term}%",))
    return {"rows": cur.fetchall()}
