app.get("/orders", (req, res) => {
  const limit = parseInt(req.query.limit, 10);
  db.query("SELECT * FROM orders LIMIT " + limit);
});
