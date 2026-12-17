function executeSql(db: any, sql: string) {
    return db.execute(sql);
}
export function search(req: any, db: any) {
    const sql = "SELECT * FROM users WHERE id = " + req.query.id;
    return executeSql(db, sql);
}
