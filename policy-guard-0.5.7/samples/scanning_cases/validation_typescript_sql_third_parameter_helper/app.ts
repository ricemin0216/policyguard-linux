function executeSql(db: any, origin: string, sql: string) {
    return db.execute(sql);
}
export function search(req: any, db: any) {
    return executeSql(db, "web", "SELECT * FROM users WHERE id = " + req.params.id);
}
