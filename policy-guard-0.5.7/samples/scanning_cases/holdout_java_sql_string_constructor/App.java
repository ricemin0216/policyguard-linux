class App {
    void handle(javax.servlet.http.HttpServletRequest request, java.sql.Statement db) throws Exception {
        String identifier = new String(request.getParameter("id"));
        db.executeQuery("SELECT * FROM users WHERE id=" + identifier);
    }
}
