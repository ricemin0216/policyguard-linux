app.get("/read", (req, res) => {
  const name = req.query.file;
  if (!name.startsWith("public")) throw new Error("unsupported file");
  fs.readFileSync("/srv/public/" + name);  // EXPECT_FINDING
});
