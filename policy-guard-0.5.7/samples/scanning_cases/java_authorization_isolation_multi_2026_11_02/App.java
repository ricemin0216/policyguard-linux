public class App {
    void update(javax.servlet.http.HttpServletRequest request) {
        repository.updateForTenant(request.getParameter("tenant"), request.getParameter("record"));  // EXPECT_FINDING
    }
    void delete(javax.servlet.http.HttpServletRequest request) {
        repository.deleteForTenant(request.getParameter("tenant"), request.getParameter("record"));  // EXPECT_FINDING
    }
}
