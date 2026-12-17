app.get("/users", (req: Request, res: Response) => {
  const value = req.query.id;
  db.query("SELECT * FROM users WHERE id=" + value); // EXPECT_FINDING
});
