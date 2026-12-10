// Copyright 2026 Phil Harris. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package app

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const backupTestPass = "correct horse"

var backupTestData = []byte("github 6 JBSWY3DPEHPK3PXP\nslack 8 CPJCTJNNHACYIPWT 00000000000000000000\n")

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

func commitCount(t *testing.T, dir string) int {
	t.Helper()
	out, err := runGit(dir, "rev-list", "--count", "HEAD")
	if err != nil {
		t.Fatalf("counting commits: %v", err)
	}
	n, err := strconv.Atoi(out)
	if err != nil {
		t.Fatalf("parsing commit count %q: %v", out, err)
	}
	return n
}

func TestBackup_WritesEncryptedSnapshotAndCommits(t *testing.T) {
	requireGit(t)
	dir := filepath.Join(t.TempDir(), "backup")

	name, err := runBackup(backupTestData, dir, backupTestPass, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatalf("runBackup: %v", err)
	}
	if name != "keychain-20260102-030405.enc" {
		t.Errorf("snapshot name = %q", name)
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("reading snapshot: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte(magicHeader)) || bytes.Contains(raw, []byte("JBSWY3DPEHPK3PXP")) {
		t.Errorf("snapshot is not encrypted")
	}
	if got := commitCount(t, dir); got != 1 {
		t.Errorf("commits = %d, want 1", got)
	}
}

func TestBackup_UnchangedKeychainIsSkipped(t *testing.T) {
	requireGit(t)
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := runBackup(backupTestData, dir, backupTestPass, time.Now()); err != nil {
		t.Fatalf("first backup: %v", err)
	}

	name, err := runBackup(backupTestData, dir, backupTestPass, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("second backup: %v", err)
	}
	if name != "" {
		t.Errorf("unchanged keychain wrote snapshot %q", name)
	}
	if got := commitCount(t, dir); got != 1 {
		t.Errorf("commits = %d, want 1", got)
	}
}

func TestBackup_RefusesEmptyKeychain(t *testing.T) {
	requireGit(t)
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := runBackup([]byte("\n"), dir, backupTestPass, time.Now()); err == nil {
		t.Error("expected error for empty keychain")
	}
}

func TestBackup_PushesToRemote(t *testing.T) {
	requireGit(t)
	remote := filepath.Join(t.TempDir(), "remote.git")
	if _, err := runGit(t.TempDir(), "init", "-q", "--bare", remote); err != nil {
		t.Fatalf("creating bare remote: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := runBackup(backupTestData, dir, backupTestPass, time.Now()); err != nil {
		t.Fatalf("first backup: %v", err)
	}
	if _, err := runGit(dir, "remote", "add", "origin", remote); err != nil {
		t.Fatalf("adding remote: %v", err)
	}
	name, err := runBackup(append(backupTestData, []byte("new 6 JBSWY3DPEHPK3PXP\n")...), dir, backupTestPass, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("backup with remote: %v", err)
	}
	out, err := exec.Command("git", "--git-dir", remote, "ls-tree", "--name-only", "main").CombinedOutput()
	if err != nil {
		t.Fatalf("listing remote: %v: %s", err, out)
	}
	if !strings.Contains(string(out), name) {
		t.Errorf("remote missing %s; tree: %q", name, out)
	}
}

func TestRestore_RoundTripKeepsPreRestoreCopy(t *testing.T) {
	requireGit(t)
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := runBackup(backupTestData, dir, backupTestPass, time.Now()); err != nil {
		t.Fatalf("backup: %v", err)
	}

	keychainFile := filepath.Join(t.TempDir(), "keychain")
	if err := os.WriteFile(keychainFile, []byte("stale 6 AAAAAAAAAAAAAAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runRestore(keychainFile, dir, backupTestPass, "", strings.NewReader("yes\n"), &out); err != nil {
		t.Fatalf("restore: %v", err)
	}

	raw, err := os.ReadFile(keychainFile)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decryptData(raw, backupTestPass)
	if err != nil {
		t.Fatalf("restored file does not decrypt: %v", err)
	}
	if !bytes.Equal(restored, backupTestData) {
		t.Errorf("restored data = %q, want %q", restored, backupTestData)
	}
	pre, err := os.ReadFile(keychainFile + ".pre-restore")
	if err != nil {
		t.Fatalf("pre-restore copy missing: %v", err)
	}
	if !bytes.Contains(pre, []byte("stale")) {
		t.Errorf("pre-restore copy has wrong content: %q", pre)
	}
}

func TestRestore_RequiresConfirmation(t *testing.T) {
	requireGit(t)
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := runBackup(backupTestData, dir, backupTestPass, time.Now()); err != nil {
		t.Fatalf("backup: %v", err)
	}
	keychainFile := filepath.Join(t.TempDir(), "keychain")

	err := runRestore(keychainFile, dir, backupTestPass, "", strings.NewReader("no\n"), &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if _, statErr := os.Stat(keychainFile); !os.IsNotExist(statErr) {
		t.Errorf("keychain written despite cancelled restore")
	}
}

func TestRestore_WrongPassphrase(t *testing.T) {
	requireGit(t)
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := runBackup(backupTestData, dir, backupTestPass, time.Now()); err != nil {
		t.Fatalf("backup: %v", err)
	}
	keychainFile := filepath.Join(t.TempDir(), "keychain")

	err := runRestore(keychainFile, dir, "wrong", "", strings.NewReader("yes\n"), &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected decryption error with wrong passphrase")
	}
	if _, statErr := os.Stat(keychainFile); !os.IsNotExist(statErr) {
		t.Errorf("keychain written with wrong passphrase")
	}
}

func TestRestore_RejectsPathOutsideBackupDir(t *testing.T) {
	requireGit(t)
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := runBackup(backupTestData, dir, backupTestPass, time.Now()); err != nil {
		t.Fatalf("backup: %v", err)
	}
	err := runRestore(filepath.Join(t.TempDir(), "keychain"), dir, backupTestPass, "../../etc/passwd", strings.NewReader("yes\n"), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not a snapshot name") {
		t.Errorf("expected snapshot name rejection, got %v", err)
	}
}
