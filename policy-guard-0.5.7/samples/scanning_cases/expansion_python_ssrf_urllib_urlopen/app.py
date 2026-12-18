from flask import request
import urllib.request
@app.get("/proxy")
def proxy():
    destination = request.args.get("url")
    return urllib.request.urlopen(destination).read()  # EXPECT_FINDING
