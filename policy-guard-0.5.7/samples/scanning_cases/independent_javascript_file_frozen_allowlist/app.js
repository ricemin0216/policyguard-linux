function read(req, res) {
    const name = req.query.file;
    const allowed = Object.freeze(["public.txt", "guide.txt"]);
    if (!allowed.includes(name)) return res.sendStatus(400);
    res.sendFile("/srv/public/" + name);
}
