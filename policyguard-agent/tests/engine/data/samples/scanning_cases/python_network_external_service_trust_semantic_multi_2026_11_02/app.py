import requests
import httpx
def update_schema():
    return requests.put("https://schemas.example.test/service", json={}, verify=False)  # EXPECT_FINDING
def fetch_schema():
    return httpx.get("https://schemas.example.test/service", verify=False)  # EXPECT_FINDING
