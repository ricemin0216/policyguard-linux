const escapeHtml = require("escape-html");
exports.render = (req, res) => {
    const value = escapeHtml(req.query.value);
    res.send(`<p>${value}</p>`);
};
