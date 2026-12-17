from flask import request
@app.post("/refund")
def refund():
    amount = float(request.form["amount"])
    if not 0 < amount <= current_order.refundable:
        raise ValueError("invalid refund")
    payments.refund(amount)
    return {"refunded": True}
@app.post("/credit")
def credit():
    amount = float(request.form["amount"])
    if not 0 < amount <= current_order.creditable:
        raise ValueError("invalid credit")
    wallet.credit(amount)
    return {"credited": True}
