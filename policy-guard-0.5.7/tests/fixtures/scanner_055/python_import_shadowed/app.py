from flask import request
from helper import run_query
@app.get("/python_import_shadowed")
def entry():
    run_query = lambda value: value
    run_query(request.args["id"])  # CALL
