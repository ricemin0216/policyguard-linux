class App {
    @GetMapping("/health")
    void health(HttpServletRequest request) throws Exception {
        String ignored = request.getParameter("url");
        URL url = new URL("https://example.com/health");
        url.openConnection().getInputStream();
    }
}
