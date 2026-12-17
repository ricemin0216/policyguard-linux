app.get("/hello", (req: Request, res: Response) => {
  const text = req.query.text;
  const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  res.send("<div>" + escaped + "</div>");
});
