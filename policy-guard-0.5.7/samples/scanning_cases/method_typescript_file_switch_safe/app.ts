import * as fs from "fs";
export function read(req: any) {
    const name = String(req.query.file);
    switch (name) {
        case "public.txt":
            return fs.readFileSync("/srv/public/" + name, "utf8");
        default:
            throw new Error("invalid file");
    }
}
