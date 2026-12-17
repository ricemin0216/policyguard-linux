exports.query = (req, db) => {
    const amount = Number.parseFloat(req.query.amount);
    db.query("SELECT * FROM payments WHERE amount = " + amount);
};
