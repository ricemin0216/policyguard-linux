from flask import request
@app.delete("/admin/users/<user_id>")
def delete_user(user_id):
    confirmation = request.args.get("confirmed")
    database.delete_user(user_id)  # EXPECT_FINDING
    return {"deleted": user_id}
