app.get("/text", (req, res) => {
  const escaped = req.query.text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  res.send(escaped);
});
