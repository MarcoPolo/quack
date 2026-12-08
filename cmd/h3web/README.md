# h3web

Run the local HTTP/3 and HTTPS demo with a self-signed certificate.

```sh
go run ./cmd/h3web -addr 127.0.0.1:4433
```

For production, put the ACME cache and ticket keys on persistent storage. Create
the ticket key file's parent directory and make it writable by the server user.

```sh
go run ./cmd/h3web -addr :443 -domain quic.marcopolo.io,quack.marcopolo.io \
  -cache /var/lib/h3web/acme -ticket-keys /var/lib/h3web/ticket-keys \
  -git /srv/git/quack.git
```

`-domain` accepts a single host or a comma-separated list. The HTTP listener
defaults to `:80` and serves ACME HTTP-01 challenges for each host. Redirects
preserve a configured host and use the first listed host otherwise. Both
TCP HTTPS and HTTP/3 select the certificate by SNI.

Clone the quack repository from `https://github.com/MarcoPolo/quack`.
The optional `-git` flag serves a local bare repo at `/quack.git/`.

GET and HEAD requests to `quack.marcopolo.io` with `?go-get=1` serve vanity
metadata on any path. The `go-import` tag points to the GitHub repository,
and `go-source` links to directories and file lines on `main`. Use
`-go-repo` to override the repository URL for both tags. It defaults to
`https://github.com/MarcoPolo/quack` and requires an HTTPS URL.

```sh
go get quack.marcopolo.io@latest
```

HTTP/3 issues TLS tickets that permit QUIC 0-RTT. Resumed requests received in
0-RTT may use GET or HEAD, including query strings. Other methods receive
425 Too Early. The landing page identifies requests received in 0-RTT.

## Ticket keys

With an empty `-ticket-keys` flag, the server keeps the keys in memory. A
nonempty flag enables persistence. The server creates a missing file with Unix mode
`0600`, checks for rotation at startup and hourly, and rotates keys at least
24 hours old. New tickets use the current key, and the previous key remains
valid for decryption until the next rotation. A malformed file fails startup.

The version 1 file is 109 bytes, in this order.

| Bytes | Value |
| --- | --- |
| 0–4 | ASCII `H3TK` followed by the version byte `0x01` |
| 5–12 | Last rotation time in Unix seconds as a big-endian 64-bit integer |
| 13–44 | Current 32-byte key |
| 45–76 | Previous 32-byte key |
| 77–108 | SHA-256 checksum of bytes 0–76 |

The server atomically replaces the key file and uses an adjacent `.lock` file
to coordinate writers. Keep both files in a private directory. The replay
cache lives in memory, so tickets issued by a previous process can resume
with 1-RTT after a restart. The resumed connection receives a fresh ticket
that permits 0-RTT.

## Stateless resets and connection logs

Set `-reset-key FILE` to keep reset tokens valid across restarts. With
`-ticket-keys FILE` the default is `FILE.reset`. With both flags empty, the
listener uses a fresh key at startup. The server creates a missing key file
with mode `0600` and 32 random bytes, using an adjacent `.lock` file to
coordinate startup. Keep these files in a private directory such as
`/var/lib/h3web` for the systemd service.

Each closed QUIC connection logs its peer address, ALPN, duration, TLS
confirmation, resumption, 0-RTT acceptance, request count, and close cause.
