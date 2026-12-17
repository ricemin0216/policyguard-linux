@app.delete("/admin/users/<user_id>")
@require_role("admin")
def delete_user(user_id):
    database.delete_user(user_id)
    return {"deleted": user_id}
