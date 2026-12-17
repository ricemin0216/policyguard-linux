import java.math.BigDecimal;
class App {
    void query(javax.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
        BigDecimal amount = new BigDecimal(request.getParameter("amount"));
        db.createStatement().executeQuery("SELECT * FROM payments WHERE amount = " + amount.toPlainString());
    }
}
