from flask import request

def run(db):
    sql = request.args["sql"]
    db.executescript("BEGIN; " + sql + " COMMIT;")
