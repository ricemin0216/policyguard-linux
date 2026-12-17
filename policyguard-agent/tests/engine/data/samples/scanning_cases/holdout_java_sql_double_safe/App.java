class App {
    void handle(javax.servlet.http.HttpServletRequest request, java.sql.Statement db) throws Exception {
        double price = Double.parseDouble(request.getParameter("price"));
        db.executeQuery("SELECT * FROM products WHERE price=" + price);
    }
}
