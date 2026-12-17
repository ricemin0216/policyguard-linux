app.get("/users", (req: Request, res: Response) => {
  const id = parseInt(req.query.id, 10);
  if (!Number.isFinite(id)) throw new Error("invalid id");
  db.query("SELECT * FROM users WHERE id=" + id);
});
