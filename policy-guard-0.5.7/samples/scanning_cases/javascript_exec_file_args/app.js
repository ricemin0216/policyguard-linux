app.post("/echo", (req, res) => {
  const text = req.body.text;
  child_process.execFile("/bin/echo", [text], {shell: false});
});
