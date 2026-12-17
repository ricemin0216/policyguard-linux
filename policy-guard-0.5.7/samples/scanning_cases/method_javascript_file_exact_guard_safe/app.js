const fs = require("fs");
exports.read = (req) => {
    const name = req.query.file;
    if (name !== "public.txt") throw new Error("invalid file");
    return fs.readFileSync("/srv/public/" + name, "utf8");
};
