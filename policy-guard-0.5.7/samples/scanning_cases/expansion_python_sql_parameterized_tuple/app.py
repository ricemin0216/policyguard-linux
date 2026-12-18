from flask import request
@app.get("/lookup")
def lookup():
    name = request.args.get("name")
    cursor.execute("SELECT * FROM accounts WHERE name = %s", (name,))
