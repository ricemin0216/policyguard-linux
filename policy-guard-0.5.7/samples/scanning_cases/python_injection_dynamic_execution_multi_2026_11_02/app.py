import subprocess
from flask import request
@app.post("/multi")
def multi():
    user_id = request.form["id"]
    command = request.form["cmd"]
    cursor.execute("SELECT * FROM users WHERE id=" + user_id)  # EXPECT_FINDING
    return subprocess.run(command, shell=True)  # EXPECT_FINDING
