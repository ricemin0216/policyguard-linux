app.get("/health", (req: Request, res: Response) => {
  const ignored = req.query.url;
  fetch("https://example.com/health", {redirect: "error"});
});
