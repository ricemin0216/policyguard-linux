app.post("/run", (req: Request, res: Response) => {
  const command = req.body.command;
  child_process.exec(command); // EXPECT_FINDING
});
