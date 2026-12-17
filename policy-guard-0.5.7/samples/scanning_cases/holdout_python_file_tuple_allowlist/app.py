from flask import request, abort


def handler():
    name = request.args["file"]
    if name not in ("public.txt", "guide.txt"):
        abort(403)
    open("/srv/public/" + name).read()
