# authorized_keys

A small tool for keeping one SSH `authorized_keys` file in sync across many machines.
It is a single binary that runs as either a **server** or a **client**:

- The **server** holds the source `authorized_keys` file, serves it over HTTP, and
  has a web page at `/admin` for editing it.
- Each **client** downloads the file from the server on a timer and writes it to
  `/home/<user>/.ssh/authorized_keys`.

```
            ┌──────────────── server ────────────────┐
 browser ──▶│ /admin  (edit and validate keys)       │
            │ /       (raw authorized_keys contents) │◀── GET every 60s ── client (host A)
            └────────────────────────────────────────┘◀── GET every 60s ── client (host B)
```

## Server mode

```sh
authorized_keys -server -file /path/to/authorized_keys -port 8080
```

On startup the server reads `-file` into memory and serves:

| Path     | Description |
|----------|-------------|
| `/`      | The current file contents as plain text. **No authentication**: anyone who can reach the port can read the public keys. |
| `/admin` | A web editor for the file, protected by HTTP Basic Auth. |

### Admin page authentication

The admin page has no user list of its own. When you enter a username and
password, the server tries an SSH password login to `localhost:22` with those
credentials. If the login works, you're in. So any account that can SSH into the
server host with a password can edit the keys, and sshd on the server must allow
password authentication.

### Editing and validation

The admin page lists the keys that are currently configured (line number, type,
comment, SHA256 fingerprint). When you save:

1. CRLF line endings are converted to LF and a trailing newline is added.
2. Every line except blank lines and `#` comments is parsed as an
   authorized key (`golang.org/x/crypto/ssh`).
3. If any line is invalid, nothing is saved. The page shows each bad line with
   the reason, and your edits stay in the editor.
4. Otherwise the file is written to `-file` (mode `0600`), the copy in memory is
   updated, and clients get the new contents on their next poll.

## Client mode

```sh
authorized_keys -client -user alice -auth-server keys.example.com -port 8080
```

The client fetches `http://<auth-server>:<port>/` once at startup and then once
per interval (60s by default). It writes the response body to
`/home/<user>/.ssh/authorized_keys` with mode `0600` and chowns the file to
`1000:1000`.

Things to know:

- The connection is plain HTTP. Without signing (below), the client trusts
  whatever answers at that address, so run it unsigned only on a network you trust.
- Ownership is always set to UID/GID 1000, whatever `-user` is.
- The client leaves the existing file unchanged and logs why if the request
  fails, the server returns anything other than `200 OK`, any line fails to
  parse as an authorized key, or the response contains no keys at all.

## Signing

Since clients write the downloaded file straight into `authorized_keys`, anyone
who can intercept or impersonate the server could add their own key to every
host. Signing prevents that: the server signs the file with an SSH key and clients
reject anything not signed by that key.

1. Create a signing key on the server. It must not have a passphrase.

   ```sh
   ssh-keygen -t ed25519 -N "" -f /etc/authorized_keys/signing_key
   ```

   RSA keys also work; they are signed with `rsa-sha2-256`.

2. Start the server with `-sign-key`:

   ```sh
   authorized_keys -server -file /path/to/authorized_keys -sign-key /etc/authorized_keys/signing_key
   ```

3. Copy `signing_key.pub` to each client and start it with `-verify-key`:

   ```sh
   authorized_keys -client -user alice -auth-server keys.example.com -verify-key /etc/authorized_keys/signing_key.pub
   ```

The server sends the signature in the `X-Authorized-Keys-Signature` header of
the same response as the file, so a client can't pair a file with the signature
of another version. The signature covers the file contents prefixed with
`authorized_keys-v1\n`. If the signature is missing or doesn't verify, the client
logs the failure and keeps its existing file.

Both sides log the key fingerprint at startup, so you can confirm they match.
Signing is optional: a server without `-sign-key` serves unsigned files, and a
client without `-verify-key` accepts them. A client *with* `-verify-key` will
reject everything from a server that isn't signing.

Signing protects the file's integrity, not its secrecy. Anyone who can reach the
port can still read the public keys.

## Flags

| Flag           | Mode   | Default | Description |
|----------------|--------|---------|-------------|
| `-server`      | server | `false` | Run as the server. |
| `-file`        | server |         | Path of the authorized_keys file to serve and edit (required). |
| `-sign-key`    | server |         | Unencrypted SSH private key to sign the file with. See [Signing](#signing). |
| `-client`      | client | `false` | Run as a client. |
| `-verify-key`  | client |         | SSH public key the file must be signed by. See [Signing](#signing). |
| `-user`        | client |         | User whose `~/.ssh/authorized_keys` is managed (required). |
| `-auth-server` | client |         | Hostname or IP of the server. |
| `-inverval`    | client | `60s`   | How often to poll the server (Go duration, e.g. `5m`). The flag name really is spelled `inverval`. |
| `-port`        | both   | `80`    | Port the server listens on, or the port the client connects to. |
| `-version`     | both   |         | Print the version and exit. |

You must pass exactly one of `-server` or `-client`.

## Running as a systemd service

`authorized_keys.service` is an example unit that runs the binary from
`/opt/authorized_keys`. Its `ExecStart` only passes `-client`, so add your
own flags before using it:

```ini
ExecStart=/opt/authorized_keys -client -user alice -auth-server keys.example.com -port 8080
```

```sh
sudo cp authorized_keys.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now authorized_keys
```

## Building and releasing

```sh
go build -o authorized_keys .
```

Releases are built by GoReleaser (`.goreleaser.yml`) for linux and darwin on
amd64 and arm64. The version is stamped in with
`-X main.version=v<version>`; a local `go build` reports `dev`.

To cut a release, push a `v*` tag:

```sh
./tag_n_push.sh v0.3.0
```

The tag push runs `.github/workflows/ci.yml`, which builds the archives and
creates a GitHub release with notes generated by GitHub. To re-release a tag that
already exists, run the workflow by hand from the Actions tab and pass the tag.
