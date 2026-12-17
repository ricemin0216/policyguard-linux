class App {
    @GetMapping("/java_writer_reassigned")
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        String value = request.getParameter("text");
        java.io.PrintWriter writer = response.getWriter();
        writer = new java.io.PrintWriter(new java.io.StringWriter());
        writer.write(value); // OUTPUT
    }
}
