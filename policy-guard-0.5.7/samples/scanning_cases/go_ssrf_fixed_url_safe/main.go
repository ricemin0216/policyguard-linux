package main

import (
	"net/http"
)

func status(w http.ResponseWriter, r *http.Request) {
	_ = r.URL.Query().Get("refresh")
	resp, err := http.Get("https://api.internal/status")
	if err == nil {
		defer resp.Body.Close()
	}
}
