app.get("/file", (req, res) => {
  const name = req.query.file;
  if (!new Set(["public.txt", "guide.txt"]).has(name)) { return res.sendStatus(403); }
  fs.readFile("/srv/public/" + name, "utf8", res.send);
});
