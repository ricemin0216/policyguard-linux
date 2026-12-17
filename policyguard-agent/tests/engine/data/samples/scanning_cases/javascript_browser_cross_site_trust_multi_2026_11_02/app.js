window.addEventListener("message", (event) => {
    applyRemoteCommand(event.data);  // EXPECT_FINDING
});
window.addEventListener("message", (event) => {
    renderRemoteMessage(event.data);  // EXPECT_FINDING
});
