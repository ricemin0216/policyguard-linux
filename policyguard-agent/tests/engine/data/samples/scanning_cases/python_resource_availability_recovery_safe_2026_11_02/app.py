import re
from flask import request
@app.post("/match")
def match():
    return bool(re.search(r"[a-z]+", request.form["document"]))
@app.post("/rewrite")
def rewrite():
    return re.sub(r"[a-z]+", "fixed", request.form["document"])
