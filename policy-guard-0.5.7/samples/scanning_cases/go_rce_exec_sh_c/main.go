package main

import (
	"net/http"
	"os/exec"
)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	command := "ping -c 1 " + host
	cmd := exec.Command("sh", "-c", command)
	out, _ := cmd.CombinedOutput()
	w.Write(out)
}
