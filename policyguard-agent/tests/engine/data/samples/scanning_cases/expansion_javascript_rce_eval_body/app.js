app.post("/calc", (req, res) => {
  const expression = req.body.expression;
  eval(expression); // EXPECT_FINDING
});
