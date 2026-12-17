from flask import request
from helper import run_query
@app.get("/python_partial_numeric_guard")
def entry():
    value = request.args["id"]
    if request.args.get("numeric") == "yes":
        value = int(value)
    run_query(value)  # CALL
