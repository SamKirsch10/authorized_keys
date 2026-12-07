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
	"sync"

	"golang.org/x/crypto/ssh"
)

var (
	//go:embed html/admin.html
	adminHTML string
)

type Admin struct {
	authFilePath string
	serverPort   int
	signer       ssh.Signer // nil when serving unsigned

	mu           sync.RWMutex
	authContents string
	signature    string
}

func NewServer(authFilePath string, serverPort int, signer ssh.Signer) ProcessRunner {
	return &Admin{
		authFilePath: authFilePath,
		serverPort:   serverPort,
		signer:       signer,
	}
}

// setContents updates the served contents and, when signing, their signature together.
func (a *Admin) setContents(contents string) {
	var sig string
	if a.signer != nil {
		var err error
		if sig, err = signContents(a.signer, []byte(contents)); err != nil {
			log.Printf("failed to sign authorized_keys, clients will reject it: %v\n", err)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.authContents = contents
	a.signature = sig
}

func (a *Admin) contents() (string, string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.authContents, a.signature
}

func (a *Admin) Run(ctx context.Context) {

	if f, err := os.ReadFile(a.authFilePath); err != nil {
		log.Printf("failed to read auth file! %v\n", err)
		a.setContents("")
	} else {
		a.setContents(string(f))
	}

	if a.signer == nil {
		log.Println("no -sign-key given, serving authorized_keys unsigned")
	} else {
		log.Printf("signing authorized_keys with %s\n", ssh.FingerprintSHA256(a.signer.PublicKey()))
	}

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		contents, sig := a.contents()
		if sig != "" {
			w.Header().Set(signatureHeader, sig)
		}
		w.Write([]byte(contents))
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

	current, _ := a.contents()
	page := adminPage{
		User:     msg,
		Contents: current,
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
			a.setContents(newContents)
			http.Redirect(w, r, "/admin?saved=1", http.StatusSeeOther)
			return
		}
	}

	current, _ = a.contents()
	page.Keys, _ = parseAuthorizedKeys(current)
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
