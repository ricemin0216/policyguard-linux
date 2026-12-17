app.get("/hello", (req: Request, res: Response) => {
  const text = req.query.text;
  res.send("<div>" + text + "</div>"); // EXPECT_FINDING
});
