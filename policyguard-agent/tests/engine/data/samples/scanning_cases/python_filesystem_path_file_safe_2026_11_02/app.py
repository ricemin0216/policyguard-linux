from pathlib import Path
from flask import request
def contained(root, name):
    base = Path(root).resolve()
    path = (base / name).resolve()
    if base not in path.parents:
        raise ValueError("outside allowed directory")
    return path
@app.post("/upload")
def upload():
    contained("/srv/uploads", request.form["name"]).write_text("fixed content")
    return {"saved": True}
@app.get("/download")
def download():
    return contained("/srv/public", request.args["name"]).read_text()
