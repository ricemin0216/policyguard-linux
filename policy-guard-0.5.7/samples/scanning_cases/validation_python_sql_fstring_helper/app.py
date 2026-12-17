from flask import request

def execute_query(cursor, value):
    cursor.execute(f"SELECT * FROM users WHERE id = {value}")

def handler(cursor):
    execute_query(cursor, request.args["id"])
