app.get("/user", (req, res) => {
  const identifier = Number(req.query.id);
  db.query("SELECT * FROM users WHERE id=" + identifier);
});
