from flask import request


def handler(db):
    identifier = str(request.args.get("id"))
    db.execute("SELECT * FROM users WHERE id=" + identifier)
