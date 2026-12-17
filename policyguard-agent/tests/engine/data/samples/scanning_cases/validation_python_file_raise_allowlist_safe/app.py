from flask import request

def read():
    name = request.args["file"]
    if name not in {"public.txt", "guide.txt"}:
        raise ValueError("invalid file")
    return open("/srv/public/" + name).read()
