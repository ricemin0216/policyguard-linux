from flask import request
@app.get("/users")
def users():
    value = request.args["id"]
    cursor.execute("SELECT * FROM users WHERE id = ?", (value,))
