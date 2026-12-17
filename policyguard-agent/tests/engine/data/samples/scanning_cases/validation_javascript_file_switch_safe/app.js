const fs = require("fs");
exports.read = (req) => {
    const name = String(req.query.file);
    switch (name) {
        case "guide.txt":
            return fs.readFileSync("/srv/public/" + name, "utf8");
        default:
            throw new RangeError("invalid file");
    }
};
