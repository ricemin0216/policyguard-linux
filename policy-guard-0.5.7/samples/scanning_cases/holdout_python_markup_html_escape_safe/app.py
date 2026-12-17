from flask import request
from markupsafe import Markup
import html


def handler():
    escaped = html.escape(request.args.get("text"))
    return Markup(escaped)
