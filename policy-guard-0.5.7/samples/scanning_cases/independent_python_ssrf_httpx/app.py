import httpx
from flask import request

def fetch():
    url = request.args.get("url")
    return httpx.get(url, timeout=5)
