import requests
import httpx
def update_schema():
    return requests.put("https://schemas.example.test/service", json={}, verify=True)
def fetch_schema():
    return httpx.get("https://schemas.example.test/service")
