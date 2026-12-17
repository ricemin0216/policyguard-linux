from flask import request
from markupsafe import escape

def render():
    return "<p>" + str(escape(request.args["name"])) + "</p>"
