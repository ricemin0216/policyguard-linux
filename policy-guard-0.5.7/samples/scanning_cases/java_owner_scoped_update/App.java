public class App {
    void update(javax.servlet.http.HttpServletRequest request, java.security.Principal principal) {
        String record = request.getParameter("record");
        repository.updateForOwner(principal.getName(), record, request.getParameter("value"));
    }
}
