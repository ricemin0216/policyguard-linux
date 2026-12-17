app.get("/fetch", (req, res) => {
  const destination = req.query.url;
  fetch(destination); // EXPECT_FINDING
});
