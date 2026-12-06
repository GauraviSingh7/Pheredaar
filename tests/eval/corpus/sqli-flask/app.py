import sqlite3

from flask import Flask, request

app = Flask(__name__)


def get_connection():
    return sqlite3.connect("app.db")


@app.route("/user")
def lookup_user():
    uid = request.args.get("id", "")
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT name, email FROM users WHERE id = " + uid)
    return {"rows": cur.fetchall()}


@app.route("/search")
def search_users():
    term = request.args.get("q", "")
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT name FROM users WHERE name LIKE '%%%s%%'" % term)
    return {"rows": cur.fetchall()}
