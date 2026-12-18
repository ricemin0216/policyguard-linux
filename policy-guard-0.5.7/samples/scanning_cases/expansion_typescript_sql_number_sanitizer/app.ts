app.get("/users", (req: Request, res: Response) => {
  const id = Number(req.query.id);
  if (!Number.isFinite(id)) throw new Error("invalid id");
  db.query("SELECT * FROM users WHERE id = " + id);
});
