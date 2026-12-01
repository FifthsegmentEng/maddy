# maddy (zut.no overlay)

Overlay on [foxcpp/maddy](https://github.com/foxcpp/maddy) and [foxcpp/go-imap-sql](https://github.com/foxcpp/go-imap-sql) built for `zut.no`.

## Why this fork exists

Upstream Maddy stores message bodies as plaintext files on disk and caches headers in plaintext SQLite (`imaps.db`), with no built-in per-user encryption or delivery hook that can mutate message bodies.

This overlay adds per-user encryption at rest while keeping Maddy's low memory footprint (~30 MB idle):
- Each user has an X25519 keypair: the public key seals incoming mail on SMTP delivery (even while logged out); the private key is encrypted with the user's IMAP password (Argon2id) and only unwrapped in memory while logged in.
- Someone with access to the disks or backups cannot read stored mail.

## How it works

Rather than maintaining a full forked git history, this repo holds only our overlay files and exact-match patches:
- `Dockerfile` pins `MADDY_COMMIT` and `GO_IMAP_SQL_COMMIT`, clones both at build time, applies `patch.go`, and builds the image.
- `patch.go` applies exact-match edits and fails loudly if an upstream change moves a hook.
- `.github/workflows/build.yml` builds and pushes `ghcr.io/fifthsegmenteng/maddy:<tag>` on push or tag.

## Updating upstream

1. Update `MADDY_COMMIT` in `Dockerfile` (and `GO_IMAP_SQL_COMMIT` to match Maddy's `go.mod`).
2. Push or run `docker build .` — if any patch target moved, `patch.go` will report the exact mismatch.
3. Tag a release (e.g. `<short-sha>-zut1`) to publish the image for `infrastructure/machines.yaml`.
