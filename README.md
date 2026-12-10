# 2fa — Two-Factor Auth Agent

|<a href="#"><img src="https://img.shields.io/badge/go-1.24-blue"></a>
<a href="#"><img src="https://img.shields.io/badge/license-BSD--3--Clause-green"></a>

A zero-frills TOTP/HOTP authenticator that lives in your terminal. No phone app,
no browser extension — just a single Go binary and a plaintext (or optionally
encrypted) keychain file.

Forked from [the Go authors' 2fa](https://github.com/rsc/2fa).
Adds an interactive TUI menu with live countdown, clipboard by default,
AES-256-GCM encryption, HOTP support, OTP URI import, keychain validation,
export/import for migration, and cross-platform clipboard (macOS, Windows,
Linux).

---

## Quick start

Download the latest release from [the Releases page](https://github.com/pharrisee/2fa/releases) (Linux, macOS, Windows — tarball or zip), or with Go installed:

```
go install github.com/pharrisee/2fa@latest
```

Then add a key and get a code:

```
2fa add github
2fa key for github: uksroa3fjae252vu

2fa github
760414

# Interactive menu (default)
2fa

# See all codes at once
2fa all
```

---

## Usage

| Command | What it does |
|---------|-------------|
| `2fa` | Interactive menu (default) with live countdown |
| `2fa <name>` | Print + copy a code (case-insensitive) |
| `2fa add [--hotp] [--7¦--8] <name>` | Add a new key |
| `2fa add <otpauth://URI>` | Import a key from an otpauth:// URI |
| `2fa delete <name>` | Delete a key |
| `2fa rename <old> <new>` | Rename a key |
| `2fa list` | List all stored key names |
| `2fa all` | Print codes for all time-based keys |
| `2fa export` | Print decrypted keychain to stdout |
| `2fa import` | Read keychain from stdin and write to file |
| `2fa encrypt` | Encrypt the plaintext keychain in place (needs `2FA_PASS`) |
| `2fa backup` | Encrypt a snapshot of the keychain into the backup git repo (needs `2FA_PASS`) |
| `2fa restore [snapshot]` | Restore the latest (or named) snapshot after confirmation (needs `2FA_PASS`) |
| `2fa validate` | Check keychain file integrity |
| `2fa version` | Print version |

### Adding a key

`2fa add <name>` prompts on stderr for the secret, reads it from stdin.
Secrets are short case-insensitive strings of letters A–Z and digits 2–7
(the standard base32 encoding used by Google Authenticator and friends).

You can also pass an `otpauth://` URI (the standard export format used by
Google Authenticator, Authy, etc.) directly as the argument — the secret,
name, type (TOTP/HOTP), and digit count are extracted automatically. No
stdin prompt needed:

```bash
2fa add "otpauth://totp/GitHub:phil@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
```

**Flags:**
| Flag | Effect |
|------|--------|
| *(none)* | TOTP (time-based), 6 digits |
| `-hotp` | HOTP (counter-based) instead of TOTP |
| `-7` | 7-digit codes |
| `-8` | 8-digit codes |

Flags are ignored when importing an `otpauth://` URI (the URI specifies
everything).

### Deleting / renaming keys

```bash
2fa delete github          # remove a key
2fa rename github gh        # rename a key
```

Both operations use case-insensitive lookup (same as `2fa <name>`).

### Validating the keychain

```bash
2fa validate
```

Parses every line in the keychain and reports:
- Missing or extra fields
- Invalid digit counts (must be 6, 7, or 8)
- Invalid base32 secrets
- Bad HOTP counter fields (wrong width or non-numeric)
- Duplicate key names

### Getting a code

**`2fa name`** — finds the key (case-insensitive), generates the code,
copies it to the clipboard, and prints it.

**`2fa`** (no args) — opens an interactive TUI with a highlighted list.
Arrow keys move the highlight, typing filters the list, Enter selects.
The code is copied to clipboard.

Each entry shows a live countdown (`[12s]`) for TOTP keys, updated every
second. HOTP keys display `[HOTP]` instead.

**`2fa all`** (no args) — prints codes for all time-based keys side-by-side.

**Case-insensitive lookup** — `2fa gitlab` matches `Gitlab`, `GITHUB`
matches `GitHub`. If two keys differ only by case, it'll tell you.

---

## Keychain file

The keychain lives at `$XDG_CONFIG_HOME/2fa/keychain` (default `~/.config/2fa/keychain`).
Override with `$2FA_FILE`. Generated data, such as the planned backup repo, belongs in
`$XDG_DATA_HOME/2fa` (default `~/.local/share/2fa`). Relative `XDG_*` values are ignored, as the spec requires.

### Plaintext format (default)

Each line: `name digits base32secret [counter]`

```
github 6 EXOL2RVI5NHZN4P3
gitlab 6 M454VBSCIRHXLZZH
slack 8 CPJCTJNNHACYIPWT  00000000000000000000
```

The optional `counter` field (20 zero-padded digits) marks a key as HOTP.

### Encrypted format

Set the environment variable `2FA_PASS` to enable AES-256-GCM encryption
with Argon2id key derivation:

```bash
export 2FA_PASS="your-secret-passphrase"
2fa add myservice     # file is encrypted on write
```

Encrypted files are prefixed with `2FA!v1\n` followed by base64-encoded
`salt || nonce || ciphertext`. Unencrypted files (no header) remain fully
backward compatible.

If the file is encrypted but `2FA_PASS` is unset, 2fa errors out with a
helpful message. If the file is plaintext and `2FA_PASS` is set, it's
upgraded to encrypted on the next write. To encrypt immediately without
changing any key, run `2fa encrypt` (already-encrypted files are left alone).

---

## Architecture

```mermaid
graph TD
    File(("~/.config/2fa/keychain"))
    File -->|read / write| Keychain["Keychain (parsed)"]
    Keychain --> TOTP["TOTP\ndrift tolerance"]
    Keychain --> HOTP["HOTP\nincr counter"]
    Keychain --> Menu["Menu\nbubbletea TUI"]
    TOTP --> Clipboard["clipboard"]
    HOTP --> Clipboard
    Menu --> Clipboard

    style File fill:#f9f9f9,stroke:#333
    style Clipboard fill:#e3f2fd,stroke:#1565c0
```

- **TOTP**: RFC 6238 — HMAC-SHA1, 30s time step, dynamic truncation, ±1 window tolerance
- **HOTP**: RFC 4226 — HMAC-SHA1, counter persisted in-file, auto-incremented on use
- **Encryption**: AES-256-GCM + Argon2id (time=3, mem=64MB, threads=4)
- **Clipboard**: cross-platform via `wl-copy`/`xclip`/`xsel` (Linux), `pbcopy` (macOS), or `clip` (Windows)
- **TUI**: custom `bubbletea` model with real-time filtering, no external widget deps

---

## Example: full GitHub 2FA flow

1. Go to GitHub Settings → Password and authentication →
   **Enable two-factor authentication**
2. At "Scan this barcode with your app", click
   **"enter this text code instead"**
3. Copy the secret and add it:

```
$ 2fa add github
2fa key for github: nzxxiidbebvwk6jb
$
```

4. Whenever prompted, get a code:

```
$ 2fa github
268346
```

That's it. The code is in your clipboard and on your screen.

---

## Backup and restore

`2fa backup` encrypts the keychain (AES-256-GCM, Argon2id, as above) into a timestamped
`keychain-YYYYMMDD-HHMMSS.enc` file in a git repository at
`$XDG_DATA_HOME/2fa/backup` (default `~/.local/share/2fa/backup`). It requires `2FA_PASS`,
so plaintext never leaves the machine. If the keychain matches the latest snapshot, nothing
is written.

One-time setup, using a private GitHub repo:

```bash
gh repo create 2fa-backup --private
git init -b main ~/.local/share/2fa/backup      # or let `2fa backup` create it
git -C ~/.local/share/2fa/backup remote add origin git@github.com:<you>/2fa-backup.git
```

Then:

```bash
2fa backup                 # snapshot, commit, and push if a remote is set
2fa restore                # restore the latest snapshot (asks for "yes")
2fa restore keychain-20260102-030405.enc   # restore a specific snapshot
```

On a new machine, clone the repo first (`git clone <url> ~/.local/share/2fa/backup`),
then run `2fa restore` with the same `2FA_PASS`.

`restore` keeps the previous keychain as `keychain.pre-restore` in the config directory.
HOTP counters come back as they were at snapshot time, so resync any HOTP service you used
after that snapshot. Git history keeps every snapshot; nothing is pruned automatically.

---

## Migrating to a new machine

```bash
# On the old machine:
2fa export > 2fa-keys.txt

# Copy 2fa-keys.txt to the new machine (scp, usb, whatever)

# On the new machine:
2fa import < 2fa-keys.txt
```

This works regardless of whether the keychain is encrypted — `export` always
outputs decrypted plaintext, and `import` will re-encrypt if `2FA_PASS` is set
on the new machine.

You can also just copy the raw file directly:

```bash
scp old-machine:~/.config/2fa/keychain new-machine:~/.config/2fa/keychain
```

But `export`/`import` is safer when encryption is involved — it handles
decrypting on the source and re-encrypting on the destination.

---

## Development

```bash
git clone https://github.com/pharrisee/2fa
cd 2fa
go build -o ~/.local/bin/2fa .
go vet ./...
```

Simple Go project, no build system. Implementation in `internal/app/`. The only external dependencies are:

| Dependency | Purpose |
|-----------|---------|
| `charmbracelet/bubbletea` | TUI framework for `menu` |
| `golang.org/x/crypto/argon2` | Key derivation for encrypted keychain |

---

## Notes

- TOTP codes are derived from a hash of the key and the current time (30s window
  with ±1 tolerance). System clock should be accurate within ~90 seconds.
- The keychain file has no built-in locking — concurrent writes from multiple
  invocations could corrupt it (rare in practice).
- HOTP keys are excluded from `2fa` (all) since generating a code consumes
  the counter. Use `2fa <name>` or the menu for HOTP keys.
