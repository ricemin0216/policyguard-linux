from flask import request

def execute_query(cursor, value):
    cursor.execute("SELECT * FROM payments WHERE amount = " + str(value))

def handler(cursor):
    value = float(request.args["amount"])
    execute_query(cursor, value)
