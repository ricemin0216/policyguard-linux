import java.util.List;
class App {
    private static final List<String> ALLOWED = List.of("report.pdf", "summary.pdf");
    @GetMapping("/files")
    void read(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        if (!ALLOWED.contains(name)) {
            throw new IllegalArgumentException("blocked");
        }
        try (FileInputStream stream = new FileInputStream(name)) {
            stream.read();
        }
    }
}
