app.get("/read", (req: Request, res: Response) => {
  const filename = "/srv/reports/" + req.params.name;
  fs.readFileSync(filename); // EXPECT_FINDING
});
