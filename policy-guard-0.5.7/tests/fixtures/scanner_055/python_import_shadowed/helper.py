def run_query(value):
    cursor.execute("SELECT * FROM t WHERE id=" + value)
