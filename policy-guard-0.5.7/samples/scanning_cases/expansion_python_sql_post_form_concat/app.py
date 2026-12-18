from flask import request
@app.post("/lookup")
def lookup():
    name = request.form.get("name")
    sql = "SELECT * FROM accounts WHERE name = '" + name + "'"
    cursor.execute(sql)  # EXPECT_FINDING
