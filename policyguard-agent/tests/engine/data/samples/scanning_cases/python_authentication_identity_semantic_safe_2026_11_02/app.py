from flask import request
@app.post("/admin/roles")
@require_role("admin")
def grant_role():
    database.grant_role(request.form["user_id"])
    return {"granted": True}
@app.delete("/admin/sessions/<session_id>")
@login_required
def revoke_session(session_id):
    database.revoke_session(session_id)
    return {"revoked": True}
