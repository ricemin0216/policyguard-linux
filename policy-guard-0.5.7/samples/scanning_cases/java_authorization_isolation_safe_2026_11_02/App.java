public class App {
    void update(javax.servlet.http.HttpServletRequest request, User currentUser) {
        repository.updateForOwner(currentUser.id(), request.getParameter("record"));
    }
    void delete(javax.servlet.http.HttpServletRequest request, User currentUser) {
        repository.deleteForOwner(currentUser.id(), request.getParameter("record"));
    }
}
