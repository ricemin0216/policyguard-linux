from flask import request
@app.delete("/admin/users/<user_id>")
@require_role("admin")
def delete_user(user_id):
    database.delete_user(user_id)
    return {"deleted": user_id}
@app.post("/admin/password-reset")
@require_role("admin")
def reset_password():
    database.reset_password(request.form["user_id"])
    return {"reset": True}
