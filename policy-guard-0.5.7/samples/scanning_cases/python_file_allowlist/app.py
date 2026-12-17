from flask import request
@app.get("/download")
def download():
    name = request.args.get("name")
    if name not in {"public.txt", "guide.txt"}:
        raise ValueError("unsupported file")
    return open("/srv/public/" + name, "rb").read()
