app.post("/search", (req, res) => {
  const name = req.body.name;
  db.execute(`SELECT * FROM users WHERE name='${name}'`); // EXPECT_FINDING
});
