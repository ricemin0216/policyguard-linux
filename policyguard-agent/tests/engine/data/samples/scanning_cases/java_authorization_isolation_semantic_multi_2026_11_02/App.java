public class App {
    void archive(javax.servlet.http.HttpServletRequest request) {
        repository.archiveForTenant(request.getParameter("tenant"), request.getParameter("record"));  // EXPECT_FINDING
    }
    void share(javax.servlet.http.HttpServletRequest request) {
        repository.shareForTenant(request.getParameter("tenant"), request.getParameter("record"));  // EXPECT_FINDING
    }
}
