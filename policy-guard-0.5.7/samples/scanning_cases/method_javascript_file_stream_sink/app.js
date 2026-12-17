const fs = require("fs");
exports.read = (req, res) => {
    const name = req.query.file;
    fs.createReadStream("/srv/public/" + name).pipe(res);
};
