app.get("/script", (req, res) => {
  const escaped = req.query.text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  res.send("<script>const value = '" + escaped + "';</script>");
});
