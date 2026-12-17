class App {
    @GetMapping("/users")
    void users(HttpServletRequest request) {
        String id = String.valueOf(request.getParameter("id"));
        statement.executeQuery("SELECT * FROM users WHERE id=" + id);  // EXPECT_FINDING
    }
}
