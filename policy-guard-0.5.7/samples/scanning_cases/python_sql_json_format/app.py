from flask import request
@app.post("/lookup")
def lookup():
    value = request.get_json()["filter"]
    query = f"SELECT name FROM users WHERE name='{value}'"
    return db.execute(query)  # EXPECT_FINDING
