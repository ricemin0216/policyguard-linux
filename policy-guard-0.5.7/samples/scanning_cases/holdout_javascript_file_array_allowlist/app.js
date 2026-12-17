app.get("/file", (req, res) => {
  const name = req.query.file;
  if (!["public.txt", "guide.txt"].includes(name)) { return res.sendStatus(403); }
  fs.readFile("/srv/public/" + name, "utf8", res.send);
});
