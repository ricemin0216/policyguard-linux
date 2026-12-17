from decimal import Decimal
from flask import request

def query(db):
    amount = Decimal(request.form["amount"]).quantize(Decimal("0.01"))
    db.execute("SELECT * FROM payments WHERE amount = " + format(amount, "f"))
