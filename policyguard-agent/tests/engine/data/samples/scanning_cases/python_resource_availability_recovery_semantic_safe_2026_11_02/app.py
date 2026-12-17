import re
from flask import request
@app.post("/compile")
def compile_pattern():
    pattern = re.compile(r"[a-z]+")
    return bool(pattern.search(request.form["document"]))
@app.post("/fullmatch")
def fullmatch():
    return bool(re.fullmatch(r"[a-z]+", request.form["document"]))
