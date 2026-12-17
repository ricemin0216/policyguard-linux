export function render(req: any, res: any) {
    const value = Number(req.query.value);
    res.send(`<p>${value}</p>`);
}
