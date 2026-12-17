class App {
    void handle(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!java.util.List.of("public.txt", "guide.txt").contains(name)) { return; }
        new java.io.FileReader("/srv/public/" + name);
    }
}
