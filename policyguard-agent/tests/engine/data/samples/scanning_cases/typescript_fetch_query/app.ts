app.get("/fetch", (req: Request, res: Response) => {
  const destination = req.query.url;
  fetch(destination); // EXPECT_FINDING
});
