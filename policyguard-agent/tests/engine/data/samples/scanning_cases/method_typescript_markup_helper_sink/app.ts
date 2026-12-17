function sendHtml(res: any, html: string) {
    res.send(html);
}
export function render(req: any, res: any) {
    sendHtml(res, "<p>" + req.query.value + "</p>");
}
