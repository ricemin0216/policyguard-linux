class App {
    void read(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!name.contains("public")) { return; }
        new java.io.FileInputStream("/srv/public/" + name);
    }
}
