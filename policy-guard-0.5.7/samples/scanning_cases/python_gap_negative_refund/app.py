from flask import request
@app.post("/refund")
def refund():
    amount = float(request.form["amount"])
    payments.refund(amount)  # EXPECT_FINDING
    return {"refunded": amount}
