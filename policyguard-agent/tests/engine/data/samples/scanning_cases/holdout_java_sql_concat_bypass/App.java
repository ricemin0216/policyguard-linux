class App {
    void handle(javax.servlet.http.HttpServletRequest request, java.sql.Statement db) throws Exception {
        String identifier = request.getParameter("id").trim();
        db.executeQuery("SELECT * FROM users WHERE id=" + identifier);
    }
}
