import * as escapeHtml from "escape-html";
function sendHtml(res: any, html: string) {
    res.send(html);
}
export function render(req: any, res: any) {
    const value = escapeHtml(req.query.value);
    sendHtml(res, `<p>${value}</p>`);
}
