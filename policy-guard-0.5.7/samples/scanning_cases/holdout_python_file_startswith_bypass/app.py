from flask import request, abort


def handler():
    name = request.args["file"]
    if not name.startswith("public"):
        abort(403)
    open("/srv/public/" + name).read()
