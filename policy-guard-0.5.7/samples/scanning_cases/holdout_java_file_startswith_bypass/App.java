class App {
    void handle(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!name.startsWith("public")) { return; }
        new java.io.FileReader("/srv/public/" + name);
    }
}
