class App {
    void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement db) throws Exception {
        String id = request.getHeader("X-Id");
        db.executeUpdate("DELETE FROM sessions WHERE id = " + id);
    }
}
