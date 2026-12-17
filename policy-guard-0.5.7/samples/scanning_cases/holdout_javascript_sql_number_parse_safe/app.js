app.get("/user", (req, res) => {
  const identifier = Number.parseInt(req.query.id, 10);
  db.query("SELECT * FROM users WHERE id=" + identifier);
});
