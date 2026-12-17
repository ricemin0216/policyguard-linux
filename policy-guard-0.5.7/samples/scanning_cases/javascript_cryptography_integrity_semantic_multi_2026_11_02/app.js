function createSessionToken() {
    return Math.random().toString(36).slice(2);  // EXPECT_FINDING
}
function createResetCode() {
    return Math.floor(Math.random() * 1000000);  // EXPECT_FINDING
}
