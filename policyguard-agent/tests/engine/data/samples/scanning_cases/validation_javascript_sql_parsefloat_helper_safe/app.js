function runQuery(db, sql) {
    return db.query(sql);
}
exports.search = (req, db) => {
    const amount = Number.parseFloat(req.query.amount);
    return runQuery(db, "SELECT * FROM payments WHERE amount = " + amount);
};
