from flask import request
@app.post("/refund")
def refund():
    payments.refund(float(request.form["amount"]))  # EXPECT_FINDING
    return {"refunded": True}
@app.post("/credit")
def credit():
    wallet.credit(float(request.form["amount"]))  # EXPECT_FINDING
    return {"credited": True}
