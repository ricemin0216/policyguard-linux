class App {
    @PostMapping("/deploy")
    void deploy(HttpServletRequest request) throws Exception {
        String target = request.getParameter("target");
        String command = "deploy.sh " + target;
        Runtime.getRuntime().exec(command); // EXPECT_FINDING
    }
}
