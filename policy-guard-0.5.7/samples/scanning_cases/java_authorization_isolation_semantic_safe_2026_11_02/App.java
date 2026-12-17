public class App {
    void archive(javax.servlet.http.HttpServletRequest request, User currentUser) {
        repository.archiveForOwner(currentUser.id(), request.getParameter("record"));
    }
    void share(javax.servlet.http.HttpServletRequest request, User currentUser) {
        repository.shareForOwner(currentUser.id(), request.getParameter("record"));
    }
}
