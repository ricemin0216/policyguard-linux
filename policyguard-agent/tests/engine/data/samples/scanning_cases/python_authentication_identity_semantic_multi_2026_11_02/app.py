from flask import request
@app.post("/admin/roles")
def grant_role():
    database.grant_role(request.form["user_id"])  # EXPECT_FINDING
    return {"granted": True}
@app.delete("/admin/sessions/<session_id>")
def revoke_session(session_id):
    database.revoke_session(session_id)  # EXPECT_FINDING
    return {"revoked": True}
