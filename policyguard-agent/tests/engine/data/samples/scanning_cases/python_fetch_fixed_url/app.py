from flask import request
import requests
@app.get("/health")
def health():
    ignored = request.args.get("url")
    return requests.get("https://example.com/health", allow_redirects=False)
