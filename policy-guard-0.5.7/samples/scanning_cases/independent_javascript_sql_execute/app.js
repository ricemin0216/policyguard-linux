function run(req, res, db) {
    const id = req.params.id;
    db.execute(`DELETE FROM sessions WHERE id = ${id}`);
}
