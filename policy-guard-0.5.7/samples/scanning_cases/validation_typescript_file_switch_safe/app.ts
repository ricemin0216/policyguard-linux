import * as fs from "fs";
export function read(req: any) {
    const name = String(req.params.file);
    switch (name) {
        case "guide.txt":
            return fs.readFileSync("/srv/public/" + name, "utf8");
        default:
            throw new RangeError("invalid file");
    }
}
