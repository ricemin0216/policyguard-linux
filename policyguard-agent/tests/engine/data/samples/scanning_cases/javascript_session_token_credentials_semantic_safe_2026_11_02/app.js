app.post("/password-login", (req, res) => {
    req.session.regenerate(() => {
        req.session.accountId = req.body.accountId;
        res.send("ok");
    });
});
app.post("/callback", (req, res) => {
    req.session.regenerate(() => {
        req.session.accountId = req.body.accountId;
        res.send("ok");
    });
});
