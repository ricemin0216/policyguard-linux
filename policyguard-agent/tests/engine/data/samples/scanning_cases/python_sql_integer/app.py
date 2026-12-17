from flask import request
@app.get("/users")
def users():
    user_id = int(request.args["id"])
    return cursor.execute("SELECT * FROM users WHERE id=" + str(user_id))
