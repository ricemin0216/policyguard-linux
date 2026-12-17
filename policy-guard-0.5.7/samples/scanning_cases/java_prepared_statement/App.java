class App {
    @GetMapping("/users")
    void users(HttpServletRequest request) throws Exception {
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE id = ?");
        statement.setString(1, request.getParameter("id"));
        statement.executeQuery();
    }
}
