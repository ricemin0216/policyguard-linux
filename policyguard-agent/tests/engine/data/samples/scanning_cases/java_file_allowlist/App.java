class App {
    @GetMapping("/read")
    void read(HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!name.equals("public.txt") && !name.equals("guide.txt")) throw new IllegalArgumentException();
        new FileInputStream("/srv/public/" + name);
    }
}
