class App {
    void runQuery(java.sql.Connection db, String sql) throws Exception {
        db.createStatement().executeQuery(sql);
    }
    void handle(javax.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
        String sql = "SELECT * FROM users WHERE id = " + request.getParameter("id");
        runQuery(db, sql);
    }
}
