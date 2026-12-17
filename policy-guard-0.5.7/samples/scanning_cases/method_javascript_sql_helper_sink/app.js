function runQuery(db, sql) {
    return db.query(sql);
}
exports.search = (req, db) => {
    const sql = "SELECT * FROM users WHERE id = " + req.query.id;
    return runQuery(db, sql);
};
