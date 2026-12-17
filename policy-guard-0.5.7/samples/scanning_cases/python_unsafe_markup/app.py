from flask import request
from markupsafe import Markup
@app.get("/hello")
def hello():
    text = request.args.get("text")
    return Markup("<div>" + text + "</div>")  # EXPECT_FINDING
