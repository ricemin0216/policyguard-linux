app.post("/login", (req, res) => {
    req.session.regenerate(() => {
        req.session.userId = req.body.userId;
        res.send("ok");
    });
});
app.post("/sso", (req, res) => {
    req.session.regenerate(() => {
        req.session.userId = req.body.userId;
        res.send("ok");
    });
});
