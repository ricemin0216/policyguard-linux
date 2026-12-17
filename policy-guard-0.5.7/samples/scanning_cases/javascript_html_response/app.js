app.get("/hello", (req, res) => {
  const text = req.query.text;
  res.send("<div>" + text + "</div>"); // EXPECT_FINDING
});
