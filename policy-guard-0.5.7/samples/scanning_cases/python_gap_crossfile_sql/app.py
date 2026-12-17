from flask import request
from helper import run_query
@app.get("/users")
def users():
    run_query(request.args["id"])  # EXPECT_FINDING
