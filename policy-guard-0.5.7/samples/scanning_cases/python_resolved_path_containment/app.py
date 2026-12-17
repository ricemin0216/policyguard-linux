from pathlib import Path
from flask import request
@app.get("/download")
def download():
    name = request.args.get("name")
    root = Path("/srv/public").resolve()
    path = (root / name).resolve()
    if root not in path.parents:
        raise ValueError("outside public directory")
    return path.read_text()
