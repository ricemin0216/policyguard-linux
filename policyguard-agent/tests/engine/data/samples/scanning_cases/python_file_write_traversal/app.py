from flask import request
@app.post("/upload")
def upload():
    name = request.form.get("name")
    path = "/srv/uploads/" + name
    with open(path, "w") as output:  # EXPECT_FINDING
        output.write("fixed content")
