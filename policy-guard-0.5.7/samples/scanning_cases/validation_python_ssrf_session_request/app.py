import requests
from flask import request

session = requests.Session()

def fetch():
    url = request.args.get("url")
    return session.request("GET", url, timeout=5)
