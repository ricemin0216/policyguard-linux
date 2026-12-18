app.get("/files/:name", (req: Request, res: Response) => {
  const name = req.params.name;
  const target = "/srv/files/" + name;
  fs.readFileSync(target); // EXPECT_FINDING
});
