class App {
    void query(javax.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
        Double amount = Double.valueOf(request.getParameter("amount"));
        db.createStatement().executeQuery("SELECT * FROM payments WHERE amount = " + amount);
    }
}
