export function query(req: any, db: any) {
    const id = Number(req.query.id);
    db.query("SELECT * FROM users WHERE id = " + id);
}
