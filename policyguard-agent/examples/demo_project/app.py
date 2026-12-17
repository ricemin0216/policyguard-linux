from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.get("/search")
def search():
    q = request.args.get("q", "")
    conn = sqlite3.connect("demo.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM items WHERE name = '" + q + "'")
    return str(cur.fetchall())

@app.get("/hello")
def hello():
    name = request.args.get("name", "")
    return "<h1>Hello " + name + "</h1>"
