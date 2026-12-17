app.post("/echo", (req: Request, res: Response) => {
  const text = req.body.text;
  child_process.execFile("/bin/echo", [text], {shell: false});
});
