from flask import request
@app.post("/payout")
def payout():
    amount = float(request.form["amount"])
    if not 0 < amount <= current_account.available:
        raise ValueError("invalid payout")
    wallet.debit(amount)
    return {"paid": True}
@app.post("/bonus")
def bonus():
    amount = float(request.form["amount"])
    if not 0 < amount <= campaign.remaining:
        raise ValueError("invalid bonus")
    wallet.credit(amount)
    return {"credited": True}
