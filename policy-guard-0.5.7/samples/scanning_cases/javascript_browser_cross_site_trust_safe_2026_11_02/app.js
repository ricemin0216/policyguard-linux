window.addEventListener("message", (event) => {
    if (event.origin !== "https://trusted.example.test") return;
    applyRemoteCommand(event.data);
});
window.addEventListener("message", (event) => {
    if (event.origin !== "https://trusted.example.test") return;
    renderRemoteMessage(event.data);
});
