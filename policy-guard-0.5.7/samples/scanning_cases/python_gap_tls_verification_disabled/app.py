import requests
def load_remote_schema():
    return requests.get("https://schemas.example.test/service.json", verify=False)  # EXPECT_FINDING
