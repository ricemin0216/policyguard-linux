class App {
    void run(javax.servlet.http.HttpServletRequest request) throws Exception {
        String command = request.getParameter("cmd");
        new ProcessBuilder(command).start();
    }
}
