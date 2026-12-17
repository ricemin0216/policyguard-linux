app.post("/password-login", (req, res) => {
    req.session.accountId = req.body.accountId;  // EXPECT_FINDING
    res.send("ok");
});
app.post("/callback", (req, res) => {
    req.session.accountId = req.body.accountId;  // EXPECT_FINDING
    res.send("ok");
});
