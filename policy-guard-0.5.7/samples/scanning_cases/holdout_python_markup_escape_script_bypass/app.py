from flask import request
from markupsafe import Markup, escape


def handler():
    escaped = escape(request.args.get("text"))
    return Markup("<script>const value = `" + escaped + "`;</script>")
