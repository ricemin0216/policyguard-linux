window.addEventListener("message", (event) => {
    if (event.origin !== "https://trusted.example.test") return;
    updateProfile(event.data);
});
window.addEventListener("message", (event) => {
    if (event.origin !== "https://trusted.example.test") return;
    navigateFrame(event.data);
});
