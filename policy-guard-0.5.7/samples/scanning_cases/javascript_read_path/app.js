app.get("/read", (req, res) => {
  const filename = "/srv/reports/" + req.params.name;
  fs.readFileSync(filename); // EXPECT_FINDING
});
