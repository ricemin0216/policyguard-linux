function runCommand(shell, command) {
    child_process.exec(command);
}
exports.run = (req) => {
    runCommand("sh", req.body.cmd);
};
