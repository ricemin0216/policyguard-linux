app.get("/health", (req, res) => {
  const ignored = req.query.url;
  fetch("https://example.com/health", {redirect: "error"});
});
