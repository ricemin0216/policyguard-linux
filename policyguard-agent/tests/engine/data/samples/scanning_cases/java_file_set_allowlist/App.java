import java.util.Set;
class App {
    @GetMapping("/read")
    void read(HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!Set.of("public.txt", "guide.txt").contains(name)) throw new IllegalArgumentException();
        new FileInputStream("/srv/public/" + name);
    }
}
