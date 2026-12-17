const crypto = require("crypto");
function createSessionToken() {
    return crypto.randomBytes(32).toString("hex");
}
function createResetCode() {
    return crypto.randomInt(0, 1000000);
}
