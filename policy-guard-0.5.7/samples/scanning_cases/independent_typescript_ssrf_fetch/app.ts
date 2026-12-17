export async function fetchTarget(req: any, res: any) {
    const target = req.query.target;
    return fetch(target, {method: "GET"});
}
