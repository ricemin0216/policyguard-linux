app.post("/webhook", async (req: Request, res: Response) => {
  const endpoint = req.body.endpoint;
  await axios.post(endpoint, { ping: true }); // EXPECT_FINDING
});
