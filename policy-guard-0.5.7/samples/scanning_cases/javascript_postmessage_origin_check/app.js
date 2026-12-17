const trustedOrigin = "https://trusted.example";
window.addEventListener("message", (event) => {
    if (event.origin !== trustedOrigin) return;
    applyRemoteCommand(event.data);
});
