import requests
def load_schema():
    return requests.get("https://schemas.example.test/service.json", verify=True)
def send_event():
    return requests.post("https://events.example.test/ingest", json={}, verify=True)
