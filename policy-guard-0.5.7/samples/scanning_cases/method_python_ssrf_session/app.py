import requests
from flask import request

def fetch():
    session = requests.Session()
    return session.get(request.args["url"], timeout=5)
