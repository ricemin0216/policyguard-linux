import re
from flask import request
@app.post("/compile")
def compile_pattern():
    pattern = re.compile(request.form["pattern"])  # EXPECT_FINDING
    return bool(pattern.search(request.form["document"]))
@app.post("/fullmatch")
def fullmatch():
    return bool(re.fullmatch(request.form["pattern"], request.form["document"]))  # EXPECT_FINDING
