class App {
    void read(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!java.util.Arrays.asList("public.txt", "guide.txt").contains(name)) throw new IllegalArgumentException();
        new java.io.FileReader("/srv/public/" + name);
    }
}
