class App {
    @PostMapping("/worker")
    void worker(HttpServletRequest request) throws Exception {
        String program = request.getParameter("program");
        new ProcessBuilder(program).start(); // EXPECT_FINDING
    }
}
