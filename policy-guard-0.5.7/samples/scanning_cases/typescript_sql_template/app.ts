app.post("/search", (req: Request, res: Response) => {
  const name = req.body.name;
  db.execute(`SELECT * FROM users WHERE name='${name}'`); // EXPECT_FINDING
});
