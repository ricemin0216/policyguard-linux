import re
from flask import request
@app.post("/match")
def match():
    pattern = request.form["pattern"]
    return bool(re.search(pattern, request.form["document"]))  # EXPECT_FINDING
