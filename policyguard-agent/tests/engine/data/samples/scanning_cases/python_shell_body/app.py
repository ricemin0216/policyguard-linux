from flask import request
import subprocess
@app.post("/run")
def run():
    command = request.form.get("command")
    subprocess.check_output(command, shell=True)  # EXPECT_FINDING
