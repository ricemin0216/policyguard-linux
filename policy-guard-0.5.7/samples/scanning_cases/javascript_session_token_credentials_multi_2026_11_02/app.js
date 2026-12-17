app.post("/login", (req, res) => {
    req.session.userId = req.body.userId;  // EXPECT_FINDING
    res.send("ok");
});
app.post("/sso", (req, res) => {
    req.session.userId = req.body.userId;  // EXPECT_FINDING
    res.send("ok");
});
