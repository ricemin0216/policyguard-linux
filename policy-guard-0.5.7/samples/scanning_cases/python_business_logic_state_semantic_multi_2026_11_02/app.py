from flask import request
@app.post("/payout")
def payout():
    wallet.debit(float(request.form["amount"]))  # EXPECT_FINDING
    return {"paid": True}
@app.post("/bonus")
def bonus():
    wallet.credit(float(request.form["amount"]))  # EXPECT_FINDING
    return {"credited": True}
