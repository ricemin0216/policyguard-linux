import json
from flask import request
@app.post("/import")
def import_object():
    return json.loads(request.data)
@app.post("/restore")
def restore_object():
    return json.loads(request.data)
