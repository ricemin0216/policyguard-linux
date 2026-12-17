class App {
    @GetMapping("/read")
    void read(HttpServletRequest request) throws Exception {
        String path = "/srv/reports/" + request.getParameter("file");
        Reader reader = new FileReader(path); // EXPECT_FINDING
    }
}
