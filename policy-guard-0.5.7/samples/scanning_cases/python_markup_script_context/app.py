from flask import request
from markupsafe import Markup, escape
@app.get("/hello")
def hello():
    text = request.args.get("text")
    return Markup("<script>const value = `" + escape(text) + "`;</script>")  # EXPECT_FINDING
