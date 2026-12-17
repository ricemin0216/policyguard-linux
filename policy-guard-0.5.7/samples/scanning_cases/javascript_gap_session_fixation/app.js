app.post("/login", (req, res) => {
    const session = req.session;
    session.userId = req.body.userId;  // EXPECT_FINDING
    res.send("ok");
});
