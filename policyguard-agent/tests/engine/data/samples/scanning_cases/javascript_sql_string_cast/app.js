app.get("/users", (req, res) => {
  const id = String(req.query.id);
  db.query("SELECT * FROM users WHERE id=" + id);  // EXPECT_FINDING
});
