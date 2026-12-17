from flask import request
import subprocess
@app.get("/echo")
def echo():
    return subprocess.check_output(["/bin/echo", request.args["text"]], shell=False)
