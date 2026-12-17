from flask import request
@app.delete("/admin/users/<user_id>")
def delete_user(user_id):
    database.delete_user(user_id)  # EXPECT_FINDING
    return {"deleted": user_id}
@app.post("/admin/password-reset")
def reset_password():
    database.reset_password(request.form["user_id"])  # EXPECT_FINDING
    return {"reset": True}
