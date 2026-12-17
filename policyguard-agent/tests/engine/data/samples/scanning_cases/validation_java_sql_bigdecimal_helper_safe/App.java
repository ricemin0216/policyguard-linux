class App {
    void runQuery(java.sql.Connection db, String sql) throws Exception {
        db.createStatement().executeQuery(sql);
    }
    void handle(javax.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
        String amount = new java.math.BigDecimal(request.getParameter("amount")).toPlainString();
        runQuery(db, "SELECT * FROM payments WHERE amount = " + amount);
    }
}
