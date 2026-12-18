app.get("/orders", (req, res) => {
  const status = req.query.status;
  db.execute("SELECT * FROM orders WHERE status = '" + status + "'"); // EXPECT_FINDING
});
