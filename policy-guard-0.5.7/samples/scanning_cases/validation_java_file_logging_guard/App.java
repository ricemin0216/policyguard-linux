class App {
    void read(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!name.equals("public.txt")) { System.out.println("other"); }
        new java.io.FileReader("/srv/public/" + name);
    }
}
