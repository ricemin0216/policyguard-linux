import pickle
from flask import request
@app.post("/load")
def load_object():
    return pickle.load(request.file)  # EXPECT_FINDING
@app.post("/loads")
def loads_object():
    return pickle.loads(request.get_data())  # EXPECT_FINDING
