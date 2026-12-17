const crypto = require("crypto");
function issueToken() {
    return crypto.randomBytes(32).toString("hex");
}
function resetToken() {
    return crypto.randomBytes(32).toString("hex");
}
