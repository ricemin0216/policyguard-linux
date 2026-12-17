app.get("/read", (req, res) => {
  const name = req.query.file;
  if (!["public.txt", "guide.txt"].includes(name)) throw new Error("unsupported file");
  fs.readFileSync("/srv/public/" + name);
});
