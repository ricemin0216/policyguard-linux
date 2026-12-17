export function run(req: any, res: any, db: any) {
    const id = Number.parseInt(req.query.id, 10);
    db.query("SELECT * FROM users WHERE id = " + id);
}
