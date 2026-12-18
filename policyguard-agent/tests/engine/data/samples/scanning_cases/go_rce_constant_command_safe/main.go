package main

import (
	"net/http"
	"os/exec"
)

func status(w http.ResponseWriter, r *http.Request) {
	_ = r.URL.Query().Get("verbose")
	out, _ := exec.Command("uname", "-a").Output()
	w.Write(out)
}
