import re
from flask import request
@app.post("/match")
def match():
    document = request.form["document"]
    return bool(re.search(r"^[a-z0-9]{1,64}$", document))
