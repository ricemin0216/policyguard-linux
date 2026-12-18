from flask import request
@app.get("/orders")
def orders():
    account_id = int(request.args.get("account_id"))
    sql = "SELECT * FROM orders WHERE account_id = %d" % account_id
    cursor.execute(sql)
