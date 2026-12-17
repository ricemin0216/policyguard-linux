function evaluate(code: string) {
    return eval(code);
}
export function run(req: any) {
    return evaluate(req.query.code);
}
