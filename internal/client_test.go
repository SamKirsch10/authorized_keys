package internal

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func generateTestKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("failed to convert to ssh public key: %v", err)
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(sshPub)), "\n")
	if comment != "" {
		line += " " + comment
	}
	return line + "\n"
}

func newTestClient(t *testing.T, serverURL, user string) *Client {
	t.Helper()
	addr := strings.TrimPrefix(serverURL, "http://")
	return NewClient(user, time.Minute, addr).(*Client)
}

func TestClientWritesManagedFile(t *testing.T) {
	dir := t.TempDir()
	proxmoxFile := filepath.Join(dir, "authorized_keys")
	proxmoxKey := generateTestKey(t, "root@pve1")
	if err := os.WriteFile(proxmoxFile, []byte(proxmoxKey), 0600); err != nil {
		t.Fatalf("failed to write sibling authorized_keys: %v", err)
	}

	key1 := generateTestKey(t, "user1@laptop")
	key2 := generateTestKey(t, "user2@workstation")
	want := key1 + key2

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(want))
	}))
	defer ts.Close()

	cur, err := osuser.Current()
	if err != nil {
		t.Fatalf("failed to get current user: %v", err)
	}

	target := filepath.Join(dir, "authorized_keys_managed")
	c := newTestClient(t, ts.URL, cur.Username)
	_, uid, gid, hasOwner := c.resolveTarget()

	c.getFile(ts.Client(), target, uid, gid, hasOwner)

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("failed to read managed target file: %v", err)
	}
	if string(got) != want {
		t.Fatalf("target contents = %q, want %q", string(got), want)
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("failed to stat target file: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("target permissions = %o, want 0600", info.Mode().Perm())
	}

	gotProxmox, err := os.ReadFile(proxmoxFile)
	if err != nil {
		t.Fatalf("failed to read sibling authorized_keys: %v", err)
	}
	if string(gotProxmox) != proxmoxKey {
		t.Fatalf("sibling authorized_keys modified: got %q, want %q", string(gotProxmox), proxmoxKey)
	}
}

func TestClientSkipsUnchangedWrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "authorized_keys_managed")
	body := generateTestKey(t, "same@host")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()

	cur, err := osuser.Current()
	if err != nil {
		t.Fatalf("failed to get current user: %v", err)
	}

	c := newTestClient(t, ts.URL, cur.Username)
	_, uid, gid, hasOwner := c.resolveTarget()

	c.getFile(ts.Client(), target, uid, gid, hasOwner)

	oldTime := time.Now().Add(-1 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(target, oldTime, oldTime); err != nil {
		t.Fatalf("failed to set mtime: %v", err)
	}

	c.getFile(ts.Client(), target, uid, gid, hasOwner)

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("failed to stat target file: %v", err)
	}
	if !info.ModTime().Equal(oldTime) {
		t.Fatalf("file was rewritten despite unchanged contents: mtime = %v, want %v", info.ModTime(), oldTime)
	}
}

func TestClientUpdatesOnKeyChange(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "authorized_keys_managed")
	key1 := generateTestKey(t, "first@host")
	key2 := generateTestKey(t, "second@host")

	var mu sync.Mutex
	responseBody := key1 + key2

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write([]byte(responseBody))
	}))
	defer ts.Close()

	cur, err := osuser.Current()
	if err != nil {
		t.Fatalf("failed to get current user: %v", err)
	}

	c := newTestClient(t, ts.URL, cur.Username)
	_, uid, gid, hasOwner := c.resolveTarget()

	// Pre-create with looser permissions to verify chmod 0600 on update.
	if err := os.WriteFile(target, []byte("old"), 0644); err != nil {
		t.Fatalf("failed to seed target file: %v", err)
	}

	c.getFile(ts.Client(), target, uid, gid, hasOwner)

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("failed to read target: %v", err)
	}
	if string(got) != key1+key2 {
		t.Fatalf("initial contents = %q, want %q", string(got), key1+key2)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("failed to stat target: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("permissions after update = %o, want 0600", info.Mode().Perm())
	}

	mu.Lock()
	responseBody = key2
	mu.Unlock()

	c.getFile(ts.Client(), target, uid, gid, hasOwner)

	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatalf("failed to read updated target: %v", err)
	}
	if string(got) != key2 {
		t.Fatalf("updated contents = %q, want %q", string(got), key2)
	}
}

func TestClientKeepsExistingOnBadResponses(t *testing.T) {
	initial := generateTestKey(t, "keep@host")

	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "http 500", status: http.StatusInternalServerError, body: "boom"},
		{name: "empty body", status: http.StatusOK, body: ""},
		{name: "invalid key line", status: http.StatusOK, body: initial + "not-a-valid-key\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "authorized_keys_managed")
			if err := os.WriteFile(target, []byte(initial), 0600); err != nil {
				t.Fatalf("failed to seed target: %v", err)
			}

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer ts.Close()

			c := newTestClient(t, ts.URL, "nonexistent_test_user_12345")
			_, uid, gid, hasOwner := c.resolveTarget()
			c.getFile(ts.Client(), target, uid, gid, hasOwner)

			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("failed to read target: %v", err)
			}
			if string(got) != initial {
				t.Fatalf("contents = %q, want existing %q", string(got), initial)
			}
		})
	}
}

func TestResolveTarget(t *testing.T) {
	cur, err := osuser.Current()
	if err != nil {
		t.Fatalf("failed to get current user: %v", err)
	}
	wantUID, err := strconv.Atoi(cur.Uid)
	if err != nil {
		t.Fatalf("failed to parse current uid %q: %v", cur.Uid, err)
	}
	wantGID, err := strconv.Atoi(cur.Gid)
	if err != nil {
		t.Fatalf("failed to parse current gid %q: %v", cur.Gid, err)
	}

	t.Run("current user default path", func(t *testing.T) {
		c := &Client{user: cur.Username}
		path, uid, gid, hasOwner := c.resolveTarget()
		wantPath := filepath.Join(cur.HomeDir, ".ssh", "authorized_keys_managed")
		if path != wantPath {
			t.Errorf("path = %q, want %q", path, wantPath)
		}
		if !hasOwner || uid != wantUID || gid != wantGID {
			t.Errorf("owner = (%d:%d, %v), want (%d:%d, true)", uid, gid, hasOwner, wantUID, wantGID)
		}
	})

	t.Run("nonexistent user fallback", func(t *testing.T) {
		missing := "definitely_nonexistent_user_987654"
		c := &Client{user: missing}
		path, _, _, hasOwner := c.resolveTarget()
		wantPath := fmt.Sprintf("/home/%s/.ssh/authorized_keys_managed", missing)
		if path != wantPath {
			t.Errorf("path = %q, want %q", path, wantPath)
		}
		if hasOwner {
			t.Errorf("hasOwner = true, want false for nonexistent user")
		}
	})

	t.Run("root user", func(t *testing.T) {
		c := &Client{user: "root"}
		path, uid, _, hasOwner := c.resolveTarget()
		if rootUser, err := osuser.Lookup("root"); err == nil {
			wantPath := filepath.Join(rootUser.HomeDir, ".ssh", "authorized_keys_managed")
			if path != wantPath {
				t.Errorf("path = %q, want %q", path, wantPath)
			}
			if !hasOwner || uid != 0 {
				t.Errorf("owner = (uid=%d, hasOwner=%v), want (uid=0, hasOwner=true)", uid, hasOwner)
			}
		} else {
			if path != "/root/.ssh/authorized_keys_managed" {
				t.Errorf("path = %q, want /root/.ssh/authorized_keys_managed", path)
			}
			if hasOwner {
				t.Errorf("hasOwner = true, want false when root lookup fails")
			}
		}
	})
}
