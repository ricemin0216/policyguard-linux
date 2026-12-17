from flask import request
@app.post("/refund")
def refund():
    amount = float(request.form["amount"])
    original = payments.original_amount(request.form["payment_id"])
    if amount <= 0 or amount > original:
        raise ValueError("invalid refund amount")
    payments.refund(amount)
    return {"refunded": amount}
