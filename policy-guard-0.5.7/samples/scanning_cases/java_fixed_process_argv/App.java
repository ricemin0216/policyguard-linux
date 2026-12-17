class App {
    @GetMapping("/echo")
    void echo(HttpServletRequest request) throws Exception {
        new ProcessBuilder("/bin/echo", request.getParameter("text")).start();
    }
}
