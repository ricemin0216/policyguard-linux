from flask import request
from .helper import run_query
@app.get("/relative")
def entry():
    run_query(request.args["id"])
