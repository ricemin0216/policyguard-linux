const fs = require("fs");
function read(req, res) {
    const name = req.query.file;
    const allowed = new Set(["public.txt", "guide.txt"]);
    if (!allowed.has(name)) return res.sendStatus(400);
    fs.readFile("/srv/public/" + name, "utf8", () => {});
}
