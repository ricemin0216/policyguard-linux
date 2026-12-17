from flask import request
import requests
@app.post("/fetch")
def fetch_url():
    url = request.json["url"]
    return requests.post(url, data="probe")  # EXPECT_FINDING
