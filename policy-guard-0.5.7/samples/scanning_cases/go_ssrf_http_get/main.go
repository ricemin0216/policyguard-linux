package main

import (
	"net/http"
)

func proxy(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	resp, err := http.Get(target)
	if err == nil {
		defer resp.Body.Close()
	}
}
