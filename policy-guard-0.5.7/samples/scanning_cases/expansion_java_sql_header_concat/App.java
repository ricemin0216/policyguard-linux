class App {
    @GetMapping("/audit")
    void audit(HttpServletRequest request) {
        String actor = request.getHeader("X-Actor");
        statement.executeQuery("SELECT * FROM audit WHERE actor='" + actor + "'"); // EXPECT_FINDING
    }
}
