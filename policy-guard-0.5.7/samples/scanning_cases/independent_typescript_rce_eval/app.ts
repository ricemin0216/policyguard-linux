export function run(req: any, res: any) {
    const code = req.body.code;
    eval(code);
}
