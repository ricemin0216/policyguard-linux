class App {
    @GetMapping("/read")
    void read(HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!name.contains("public")) throw new IllegalArgumentException();
        new FileInputStream("/srv/public/" + name);  // EXPECT_FINDING
    }
}
