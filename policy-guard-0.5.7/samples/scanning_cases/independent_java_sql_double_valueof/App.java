class App {
    void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement db) throws Exception {
        Double amount = Double.valueOf(request.getParameter("amount"));
        db.executeQuery("SELECT * FROM payments WHERE amount = " + amount);
    }
}
