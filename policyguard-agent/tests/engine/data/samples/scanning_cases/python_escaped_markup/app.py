from flask import request
from markupsafe import Markup, escape
@app.get("/hello")
def hello():
    text = request.args.get("text")
    return Markup("<div>" + escape(text) + "</div>")
