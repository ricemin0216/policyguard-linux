from flask import request
@app.post("/upload")
def upload():
    path = "/srv/uploads/" + request.form["name"]
    with open(path, "w") as output:  # EXPECT_FINDING
        output.write("fixed content")
    return {"saved": True}
@app.get("/download")
def download():
    path = "/srv/public/" + request.args["name"]
    with open(path) as source:  # EXPECT_FINDING
        return source.read()
