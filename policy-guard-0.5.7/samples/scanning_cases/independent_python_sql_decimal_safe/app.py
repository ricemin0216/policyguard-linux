from decimal import Decimal
from flask import request

def query(db):
    amount = Decimal(request.args.get("amount"))
    db.execute("SELECT * FROM payments WHERE amount = " + str(amount))
