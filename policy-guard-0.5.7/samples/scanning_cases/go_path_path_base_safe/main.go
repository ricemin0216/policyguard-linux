package main

import (
	"net/http"
	"os"
	"path"
)

func read(w http.ResponseWriter, r *http.Request) {
	name := path.Base(r.URL.Query().Get("file"))
	data, _ := os.ReadFile("/srv/files/" + name)
	w.Write(data)
}
