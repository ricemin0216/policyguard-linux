export function read(req: any, res: any) {
    const name = req.query.file;
    const allowed = new Set<string>(["public.txt", "guide.txt"]);
    if (!allowed.has(name)) return res.sendStatus(400);
    res.sendFile("/srv/public/" + name);
}
