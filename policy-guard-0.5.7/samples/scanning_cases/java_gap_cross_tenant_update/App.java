public class App {
    void update(javax.servlet.http.HttpServletRequest request) {
        String tenant = request.getParameter("tenant");
        String record = request.getParameter("record");
        repository.updateForTenant(tenant, record, request.getParameter("value"));  // EXPECT_FINDING
    }
}
