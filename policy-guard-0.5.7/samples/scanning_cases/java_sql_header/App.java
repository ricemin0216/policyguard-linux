class App {
    @GetMapping("/search")
    void search(HttpServletRequest request) {
        String filter = request.getHeader("X-Filter");
        String sql = "SELECT name FROM users WHERE name='" + filter + "'";
        statement.execute(sql); // EXPECT_FINDING
    }
}
