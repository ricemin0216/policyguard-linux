app.get("/hello", (req, res) => {
  const text = req.query.text;
  const escaped = text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  res.send("<div>" + escaped + "</div>");
});
