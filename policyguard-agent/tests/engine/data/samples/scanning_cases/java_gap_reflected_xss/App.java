class App {
    @GetMapping("/hello")
    void hello(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        response.getWriter().write("<div>" + request.getParameter("text") + "</div>"); // EXPECT_FINDING
    }
}
