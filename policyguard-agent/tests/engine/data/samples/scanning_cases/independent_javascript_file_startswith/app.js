const fs = require("fs");
function read(req, res) {
    const name = req.query.file;
    if (!name.startsWith("public")) return res.sendStatus(400);
    fs.readFileSync("/srv/public/" + name, "utf8");
}
