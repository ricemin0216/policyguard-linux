import ast
from flask import request
@app.post("/evaluate")
def evaluate():
    expression = request.form.get("expression")
    return str(ast.literal_eval(expression))
