class App {
    void runQuery(java.sql.Connection db, String origin, String sql) throws Exception {
        db.createStatement().executeUpdate(sql);
    }
    void handle(javax.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
        runQuery(db, "web", "SELECT * FROM users WHERE id = " + request.getParameter("id"));
    }
}
