class App {
    @GetMapping("/users")
    void users(HttpServletRequest request) {
        String untrusted = request.getHeader("X-Filter");
        statement.executeQuery("SELECT * FROM users LIMIT 10");
    }
}
