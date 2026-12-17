class App {
    @GetMapping("/users")
    void users(HttpServletRequest request) {
        String value = request.getParameter("id");
        statement.executeQuery("SELECT * FROM users WHERE id=" + value); // EXPECT_FINDING
    }
}
