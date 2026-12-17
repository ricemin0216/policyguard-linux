class App {
    @GetMapping("/fetch")
    void fetch(HttpServletRequest request) throws Exception {
        String destination = request.getParameter("url");
        URL url = new URL(destination); // EXPECT_FINDING
        url.openConnection().getInputStream();
    }
}
