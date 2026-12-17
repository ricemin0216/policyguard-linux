from flask import request
@app.post("/evaluate")
def evaluate():
    expression = request.form.get("expression")
    return str(eval(expression))  # EXPECT_FINDING
