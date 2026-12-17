import json
from flask import request
@app.post("/load")
def load_object():
    return json.load(request.file)
@app.post("/loads")
def loads_object():
    return json.loads(request.get_data())
