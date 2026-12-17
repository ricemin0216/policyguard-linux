from flask import request

def read():
    name = request.args.get("file")
    allowed = {"public.txt": "public", "guide.txt": "guide"}
    if name not in allowed:
        raise ValueError("invalid")
    return open("/srv/public/" + name).read()
