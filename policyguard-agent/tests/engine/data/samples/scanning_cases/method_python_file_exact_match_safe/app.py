from pathlib import Path
from flask import request

def read():
    name = request.args["file"]
    if name != "public.txt":
        raise ValueError("invalid file")
    return Path("/srv/public", name).read_text()
