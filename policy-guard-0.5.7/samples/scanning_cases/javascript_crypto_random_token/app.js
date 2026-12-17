const crypto = require("crypto");
function issueToken() {
    return crypto.randomBytes(32).toString("hex");
}
