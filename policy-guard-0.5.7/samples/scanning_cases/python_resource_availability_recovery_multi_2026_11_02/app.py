import re
from flask import request
@app.post("/match")
def match():
    return bool(re.search(request.form["pattern"], request.form["document"]))  # EXPECT_FINDING
@app.post("/rewrite")
def rewrite():
    return re.sub(request.form["pattern"], "fixed", request.form["document"])  # EXPECT_FINDING
