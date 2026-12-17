app.post("/login", (req, res, next) => {
    req.session.regenerate((error) => {
        if (error) return next(error);
        req.session.userId = req.body.userId;
        res.send("ok");
    });
});
