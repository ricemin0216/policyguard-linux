from flask import request
@app.get("/download")
def download():
    name = request.args.get("name")
    path = "/srv/reports/" + name
    return open(path, "rb").read()  # EXPECT_FINDING
