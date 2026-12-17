from flask import request

def execute_query(db, query):
    db.execute(query)

def handler(db):
    query = "SELECT * FROM users WHERE id = " + request.args["id"]
    execute_query(db, query)
