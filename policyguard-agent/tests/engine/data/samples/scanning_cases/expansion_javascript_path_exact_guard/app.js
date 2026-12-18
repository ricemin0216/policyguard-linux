app.get("/download", (req, res) => {
  const name = req.query.file;
  if (name !== "report.pdf") {
    throw new Error("forbidden");
  }
  fs.readFileSync(name);
});
