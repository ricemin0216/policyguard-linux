"""Static scan demonstration only. Do not deploy or execute this example."""
from flask import Flask, request
import subprocess

app = Flask(__name__)


@app.get("/demo/run")
def run_command():
    command = request.args.get("cmd", "")
    return subprocess.check_output(command, shell=True)
