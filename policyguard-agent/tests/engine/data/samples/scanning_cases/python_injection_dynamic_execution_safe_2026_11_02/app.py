import subprocess
from flask import request
@app.post("/multi")
def multi():
    user_id = request.form["id"]
    command = request.form["cmd"]
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    subprocess.run(["/usr/bin/printf", "%s", command], shell=False)
    return {"ok": True}
