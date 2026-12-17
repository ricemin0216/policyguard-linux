app.post("/run", (req, res) => {
  const command = req.body.command;
  child_process.exec(command); // EXPECT_FINDING
});
