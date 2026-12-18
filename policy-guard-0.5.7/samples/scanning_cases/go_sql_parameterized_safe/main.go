package main

import (
	"database/sql"
	"net/http"
)

func lookup(db *sql.DB, r *http.Request) {
	name := r.URL.Query().Get("name")
	db.Query("SELECT * FROM users WHERE name = ?", name)
}
