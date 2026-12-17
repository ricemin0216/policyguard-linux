class App {
    @GetMapping("/java_changed_to_plain")
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        String value = request.getParameter("text");
        response.setContentType("text/plain");
        response.getWriter().write(value); // OUTPUT
    }
}
