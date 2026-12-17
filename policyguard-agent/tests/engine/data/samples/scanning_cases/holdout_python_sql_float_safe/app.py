from flask import request


def handler(db):
    price = float(request.args.get("price"))
    db.execute("SELECT * FROM products WHERE price=" + str(price))
