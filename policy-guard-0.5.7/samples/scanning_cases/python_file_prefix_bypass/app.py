from flask import request
@app.get("/download")
def download():
    name = request.args.get("name")
    if not name.startswith("public"): raise ValueError("unsupported file")
    return open("/srv/public/" + name, "rb").read()  # EXPECT_FINDING
