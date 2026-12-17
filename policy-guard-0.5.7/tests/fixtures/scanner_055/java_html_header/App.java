class App {
    @GetMapping("/header-html")
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setHeader("Content-Type", "text/html");
        response.getWriter().write(request.getParameter("text")); // OUTPUT
    }
}
