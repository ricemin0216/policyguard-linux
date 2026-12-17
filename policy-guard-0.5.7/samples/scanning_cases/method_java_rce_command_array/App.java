class App {
    void run(javax.servlet.http.HttpServletRequest request) throws Exception {
        String command = request.getParameter("cmd");
        Runtime.getRuntime().exec(new String[]{"sh", "-c", command});
    }
}
