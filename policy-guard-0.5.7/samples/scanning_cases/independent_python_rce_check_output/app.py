import subprocess
from flask import request

def run():
    command = request.form.get("cmd")
    return subprocess.check_output("printf " + command, shell=True)
