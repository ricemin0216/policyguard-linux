class App {
    @GetMapping("/java_printf")
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        String value = request.getParameter("text");
        response.getWriter().printf(value); // OUTPUT
    }
}
