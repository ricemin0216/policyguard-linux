app.get("/read", (req, res) => {
  const name = req.query.file;
  const allowed = new Set(["public.txt", "guide.txt"]);
  if (!allowed.has(name)) throw new Error("unsupported file");
  fs.readFileSync("/srv/public/" + name);
});
