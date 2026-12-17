app.get("/user", (req, res) => {
  const identifier = String(req.query.id);
  db.query("SELECT * FROM users WHERE id=" + identifier);
});
