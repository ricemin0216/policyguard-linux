import java.nio.file.*;
class App {
    void read(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        Files.readAllLines(Path.of("/srv/public/" + name));
    }
}
