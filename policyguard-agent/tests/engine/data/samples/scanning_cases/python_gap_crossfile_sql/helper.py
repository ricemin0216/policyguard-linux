def run_query(value):
    cursor.execute("SELECT * FROM users WHERE id=" + value)
