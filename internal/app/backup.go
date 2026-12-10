// Copyright 2026 Phil Harris. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package app

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	snapshotPrefix = "keychain-"
	snapshotSuffix = ".enc"
	snapshotLayout = "20060102-150405" // UTC, sorts chronologically
)

// backupDir is the git repository that holds encrypted snapshots.
func backupDir() string {
	return filepath.Join(xdgDir("XDG_DATA_HOME", ".local/share"), "2fa", "backup")
}

// requirePassphrase returns 2FA_PASS. Backups are never written in plaintext.
func requirePassphrase() (string, error) {
	pass := os.Getenv("2FA_PASS")
	if pass == "" {
		return "", fmt.Errorf("2FA_PASS must be set; backups are always encrypted")
	}
	return pass, nil
}

func runGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func isRepo(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".git"))
	return err == nil
}

func hasRemote(dir string) bool {
	_, err := runGit(dir, "remote", "get-url", "origin")
	return err == nil
}

func hasUpstream(dir string) bool {
	_, err := runGit(dir, "rev-parse", "--abbrev-ref", "@{u}")
	return err == nil
}

// syncFromRemote rebases onto the remote when an upstream is configured.
// A brand-new repo with no upstream yet is left alone; the first push sets it.
func syncFromRemote(dir string) error {
	if !hasRemote(dir) || !hasUpstream(dir) {
		return nil
	}
	_, err := runGit(dir, "pull", "--rebase", "--quiet")
	return err
}

func isSnapshot(name string) bool {
	return filepath.Base(name) == name &&
		strings.HasPrefix(name, snapshotPrefix) &&
		strings.HasSuffix(name, snapshotSuffix)
}

// latestSnapshot returns the newest snapshot file name, or "" if there are none.
func latestSnapshot(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && isSnapshot(e.Name()) {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", nil
	}
	sort.Strings(names)
	return names[len(names)-1], nil
}

// runBackup encrypts data into a new timestamped snapshot, commits it, and pushes
// if a remote is configured. It returns the snapshot name, or "" if the keychain
// matches the latest snapshot and nothing was written.
func runBackup(data []byte, dir, pass string, now time.Time) (string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return "", fmt.Errorf("keychain is empty; nothing to back up")
	}
	if !isRepo(dir) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		if _, err := runGit(dir, "init", "-q", "-b", "main"); err != nil {
			return "", err
		}
	}
	if err := syncFromRemote(dir); err != nil {
		return "", err
	}

	latest, err := latestSnapshot(dir)
	if err != nil {
		return "", err
	}
	if latest != "" {
		raw, err := os.ReadFile(filepath.Join(dir, latest))
		if err != nil {
			return "", err
		}
		plain, err := decryptData(raw, pass)
		if err != nil {
			return "", fmt.Errorf("cannot decrypt latest snapshot %s (wrong 2FA_PASS?): %v", latest, err)
		}
		if bytes.Equal(plain, data) {
			return "", nil
		}
	}

	enc, err := encryptData(data, pass)
	if err != nil {
		return "", err
	}
	name := snapshotPrefix + now.UTC().Format(snapshotLayout) + snapshotSuffix
	if err := os.WriteFile(filepath.Join(dir, name), enc, 0o600); err != nil {
		return "", err
	}
	if _, err := runGit(dir, "add", "--", name); err != nil {
		return "", err
	}
	if _, err := runGit(dir, "-c", "user.name=2fa", "-c", "user.email=2fa@localhost",
		"commit", "-q", "-m", "backup "+name); err != nil {
		return "", err
	}
	if hasRemote(dir) {
		if _, err := runGit(dir, "push", "-q", "-u", "origin", "HEAD"); err != nil {
			return "", err
		}
	}
	return name, nil
}

// runRestore decrypts a snapshot (the latest if name is "") and, after the user
// types "yes", replaces keychainFile with it. The previous file is kept as
// keychainFile + ".pre-restore".
func runRestore(keychainFile, dir, pass, name string, in io.Reader, out io.Writer) error {
	if !isRepo(dir) {
		return fmt.Errorf("no backup repository at %s; clone yours there first", dir)
	}
	if err := syncFromRemote(dir); err != nil {
		return err
	}

	if name == "" {
		latest, err := latestSnapshot(dir)
		if err != nil {
			return err
		}
		if latest == "" {
			return fmt.Errorf("no snapshots in %s", dir)
		}
		name = latest
	} else if !isSnapshot(name) {
		return fmt.Errorf("not a snapshot name: %s", name)
	}

	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	plain, err := decryptData(raw, pass)
	if err != nil {
		return fmt.Errorf("decrypting %s (wrong 2FA_PASS?): %v", name, err)
	}
	k := &Keychain{
		file:          keychainFile,
		data:          plain,
		keys:          make(map[string]Key),
		useEncryption: true,
		passphrase:    pass,
	}
	k.setData()
	if len(k.keys) == 0 {
		return fmt.Errorf("%s contains no valid keys", name)
	}

	fmt.Fprintf(out, "Replace %s with %d keys from %s? Type 'yes' to continue: ", keychainFile, len(k.keys), name)
	answer, _ := bufio.NewReader(in).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" {
		return fmt.Errorf("restore cancelled")
	}

	existing, err := os.ReadFile(keychainFile)
	switch {
	case err == nil:
		if err := os.WriteFile(keychainFile+".pre-restore", existing, 0o600); err != nil {
			return err
		}
	case !os.IsNotExist(err):
		return err
	}
	if err := k.writeFile(); err != nil {
		return err
	}

	fmt.Fprintf(out, "restored %d keys from %s\n", len(k.keys), name)
	hotp := 0
	for _, key := range k.keys {
		if key.offset > 0 {
			hotp++
		}
	}
	if hotp > 0 {
		fmt.Fprintf(out, "warning: %d HOTP key(s) restored to snapshot counters; if you used them since, resync with the service\n", hotp)
	}
	return nil
}

// backupKeychain snapshots the current keychain into the backup repository.
func backupKeychain(out io.Writer) error {
	pass, err := requirePassphrase()
	if err != nil {
		return err
	}
	name, err := runBackup(openKeychain().data, backupDir(), pass, time.Now())
	if err != nil {
		return err
	}
	if name == "" {
		fmt.Fprintln(out, "no changes since the latest snapshot")
		return nil
	}
	fmt.Fprintf(out, "backed up to %s\n", name)
	return nil
}

// restoreKeychain restores the named snapshot, or the latest if name is empty.
func restoreKeychain(name string, in io.Reader, out io.Writer) error {
	pass, err := requirePassphrase()
	if err != nil {
		return err
	}
	return runRestore(keychainPath(), backupDir(), pass, name, in, out)
}
