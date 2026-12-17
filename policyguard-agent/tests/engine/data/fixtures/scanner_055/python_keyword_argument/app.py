from flask import request
from helper import run_query
@app.get("/python_keyword_argument")
def entry():
    run_query(value=request.args["id"])  # CALL
