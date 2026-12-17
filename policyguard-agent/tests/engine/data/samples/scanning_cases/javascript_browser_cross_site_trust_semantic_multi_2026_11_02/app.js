window.addEventListener("message", (event) => {
    updateProfile(event.data);  // EXPECT_FINDING
});
window.addEventListener("message", (event) => {
    navigateFrame(event.data);  // EXPECT_FINDING
});
