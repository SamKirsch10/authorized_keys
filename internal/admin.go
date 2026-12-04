package internal

import (
	"context"
	_ "embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	//go:embed html/admin.html
	adminHTML string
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

type lineError struct {
	Line   int
	Text   string
	Reason string
}

type keyInfo struct {
	Line        int
	Type        string
	Comment     string
	Fingerprint string
}

type adminPage struct {
	User     string
	Contents string
	Keys     []keyInfo
	Errors   []lineError
	ErrorMsg string
	Saved    bool
}

var adminTmpl = template.Must(template.New("admin").Parse(adminHTML))

func (a *Admin) handleAdmin(w http.ResponseWriter, r *http.Request) {
	msg, ok := checkBasicAuthAndSSH(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Basic realm=\"admin\"")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte("Unauthorized\n\n" + msg))
		return
	}

	page := adminPage{
		User:     msg,
		Contents: a.authContents,
		Saved:    r.URL.Query().Has("saved"),
	}
	status := http.StatusOK

	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Failed to parse form", http.StatusBadRequest)
			return
		}
		// Browsers submit textareas with CRLF line endings; sshd expects LF.
		newContents := strings.ReplaceAll(r.FormValue("authContents"), "\r\n", "\n")
		if newContents != "" && !strings.HasSuffix(newContents, "\n") {
			newContents += "\n"
		}
		// Keep the submitted text on failure so the user doesn't lose their edits.
		page.Contents = newContents
		if _, page.Errors = parseAuthorizedKeys(newContents); len(page.Errors) > 0 {
			status = http.StatusUnprocessableEntity
		} else if err := os.WriteFile(a.authFilePath, []byte(newContents), 0600); err != nil {
			page.ErrorMsg = "Failed to write file: " + err.Error()
			status = http.StatusInternalServerError
		} else {
			a.authContents = newContents
			http.Redirect(w, r, "/admin?saved=1", http.StatusSeeOther)
			return
		}
	}

	page.Keys, _ = parseAuthorizedKeys(a.authContents)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := adminTmpl.Execute(w, page); err != nil {
		log.Printf("failed to render admin page: %v\n", err)
	}
}

// parseAuthorizedKeys validates every line of an authorized_keys file,
// returning a summary of the valid keys and an error for each invalid line.
func parseAuthorizedKeys(contents string) ([]keyInfo, []lineError) {
	var keys []keyInfo
	var errs []lineError
	for i, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
		if err != nil {
			errs = append(errs, lineError{Line: i + 1, Text: trimmed, Reason: err.Error()})
			continue
		}
		keys = append(keys, keyInfo{
			Line:        i + 1,
			Type:        pub.Type(),
			Comment:     comment,
			Fingerprint: ssh.FingerprintSHA256(pub),
		})
	}
	return keys, errs
}
