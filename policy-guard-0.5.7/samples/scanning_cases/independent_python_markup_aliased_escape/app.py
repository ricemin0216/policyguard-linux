from html import escape as html_escape
from flask import request
from markupsafe import Markup

def render():
    value = html_escape(request.args.get("name"))
    return Markup("<p>" + value + "</p>")
