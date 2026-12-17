class App {
    @GetMapping("/java_html_encoder_in_script")
    void preview(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        String value = Encode.forHtml(request.getParameter("text"));
        response.getWriter().write("<script>" + value + "</script>"); // OUTPUT
    }
}
