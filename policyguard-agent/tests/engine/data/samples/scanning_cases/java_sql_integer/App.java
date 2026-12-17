class App {
    @GetMapping("/users")
    void users(HttpServletRequest request) {
        int id = Integer.parseInt(request.getParameter("id"));
        statement.executeQuery("SELECT * FROM users WHERE id=" + id);
    }
}
