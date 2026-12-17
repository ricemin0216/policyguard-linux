export function render(req: any, res: any) {
    const value = JSON.stringify(req.query.value);
    res.send("<script>const value = " + value + ";</script>");
}
