import * as fs from "fs";
export function read(req: any, res: any) {
    const name = String(req.params.file);
    fs.createReadStream("/srv/public/" + name).pipe(res);
}
