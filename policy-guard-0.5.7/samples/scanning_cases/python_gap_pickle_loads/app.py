import pickle
from flask import request
@app.post("/import")
def import_object():
    return pickle.loads(request.data)  # EXPECT_FINDING
