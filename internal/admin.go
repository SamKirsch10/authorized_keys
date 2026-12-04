package internal

import (
	"context"
	_ "embed"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"text/template"
)

var (
	//go:embed html/admin.html
	adminHTML string
	//go:embed html/updated.html
	updatedHTML string
)

type Admin struct {
	authFilePath string
	authContents string
	serverPort   int
}

func NewServer(authFilePath string, serverPort int) ProcessRunner {
	return &Admin{
		authFilePath: authFilePath,
		serverPort:   serverPort,
	}
}

func (a *Admin) Run(ctx context.Context) {

	if f, err := os.ReadFile(a.authFilePath); err != nil {
		log.Printf("failed to read auth file! %v\n", err)
	} else {
		a.authContents = string(f)
	}

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(a.authContents))
	})

	http.HandleFunc("/admin", a.handleAdmin)

	log.Printf("listening on port %d\n", a.serverPort)
	log.Fatal(http.ListenAndServe(fmt.Sprintf(":%d", a.serverPort), nil))
}

func (a *Admin) handleAdmin(w http.ResponseWriter, r *http.Request) {
	msg, ok := checkBasicAuthAndSSH(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Basic realm=\"admin\"")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("Unauthorized\n\n" + msg))
		return
	}

	var errorMsg string
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte("Failed to parse form"))
			return
		}
		newContents := r.FormValue("authContents")
		// Validate each key line
		lines := strings.Split(newContents, "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "#") {
				continue
			}
			if !isValidSSHKey(line) {
				errorMsg = "Error: Invalid SSH public key on line " + strconv.Itoa(i+1) + ":<br><code>" + htmlEscape(line) + "</code>"
				break
			}
		}
		if errorMsg == "" {
			a.authContents = newContents
			if err := os.WriteFile(a.authFilePath, []byte(a.authContents), 0600); err != nil {
				errorMsg = "Failed to write file: " + htmlEscape(err.Error())
			} else {
				w.Write([]byte(updatedHTML))
				return
			}
		}
	}
	w.Header().Set("Content-Type", "text/html")
	adminTmpl := template.Must(template.New("admin").Parse(adminHTML))
	adminTmpl.Execute(w, struct {
		AuthContents string
		ErrorMsg     string
	}{
		AuthContents: a.authContents,
		ErrorMsg:     errorMsg,
	})

}

// isValidSSHKey checks if a line is a valid SSH public key
func isValidSSHKey(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return true // comments and blank lines are allowed
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	if fields[0] != "ssh-rsa" && fields[0] != "ssh-ed25519" && !strings.HasPrefix(fields[0], "ecdsa-") {
		return false
	}
	keyBlob := fields[1]
	// Check base64 validity
	_, err := base64.StdEncoding.DecodeString(keyBlob)
	if err != nil {
		// Try RawStdEncoding (no padding)
		_, err2 := base64.RawStdEncoding.DecodeString(keyBlob)
		if err2 != nil {
			return false
		}
	}
	return true
}
