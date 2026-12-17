from flask import request
@app.get("/users")
def users():
    key = request.args["id"]
    sql = "SELECT * FROM users WHERE id=" + key
    cursor.execute(sql)  # EXPECT_FINDING
