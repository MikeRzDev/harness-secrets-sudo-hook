package runner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestLockedKeys(t *testing.T) {
	keygen := "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	dir := filepath.Join(t.TempDir(), "with space")
	os.Mkdir(dir, 0o700)
	locked, plain := filepath.Join(dir, "id locked"), filepath.Join(dir, "id_plain")
	for path, pass := range map[string]string{locked: "pp", plain: ""} {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", pass, "-f", path).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	pem := filepath.Join(dir, "id_pem")
	os.WriteFile(pem, []byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"), 0o600)
	if !encryptedKey(locked) || encryptedKey(plain) || !encryptedKey(pem) || encryptedKey(filepath.Join(dir, "missing")) {
		t.Fatal("encryptedKey")
	}
	log := "debug1: Offering public key: " + locked + " ED25519 SHA256:abc explicit\n" +
		"debug1: Server accepts key: " + locked + " ED25519 SHA256:abc explicit\n" +
		"debug1: Server accepts key: " + locked + " ED25519 SHA256:abc explicit\n" + // tried twice: asked once
		"debug1: Server accepts key: " + plain + " ED25519 SHA256:def explicit\n" + // no passphrase
		"debug1: Server accepts key: " + pem + " RSA SHA256:ghi agent\n" + // ssh-agent holds it
		"debug1: Server accepts key: user@laptop ED25519 SHA256:jkl agent\n" + // an agent key with no file
		"debug1: Server accepts key: relative ED25519 SHA256:mno\n" +
		"user@host: Permission denied (publickey).\n"
	if got := lockedKeys([]byte(log)); !reflect.DeepEqual(got, []string{locked}) {
		t.Fatalf("lockedKeys %q", got)
	}
	if lockedKeys([]byte("debug1: Offering public key: "+locked+" ED25519 SHA256:abc explicit\n")) != nil {
		t.Fatal("a key the server did not accept needs no passphrase")
	}
	// A FIFO or device named as a key is not read: nothing blocks.
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool)
	go func() { done <- encryptedKey(fifo) || encryptedKey("/dev/zero") }()
	select {
	case got := <-done:
		if got {
			t.Fatal("a FIFO or device read as a key")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("encryptedKey blocked on a FIFO")
	}
}

func TestPromptsArePrefixed(t *testing.T) {
	dir := t.TempDir()
	for version, want := range map[string]bool{"OpenSSH_10.2p1, LibreSSL 3.3.6": true, "OpenSSH_8.4p1 Debian": true,
		"OpenSSH_8.2p1 Ubuntu-4ubuntu0.5, OpenSSL 1.1.1f": false, "OpenSSH_7.9p1": false, "Dropbear v2022.83": false} {
		ssh := filepath.Join(dir, "ssh")
		os.WriteFile(ssh, []byte("#!/bin/sh\necho '"+version+"' >&2\n"), 0o700)
		if got := (&Runner{SSH: ssh}).promptsArePrefixed(context.Background()); got != want {
			t.Errorf("%s: %v", version, got)
		}
	}
}

func TestKeyServerAnswersEachKeyOnce(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pk")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ks, err := listenKeys(dir, token)
	if err != nil {
		t.Fatal(err)
	}
	long := "/" + string(make([]byte, 0)) + "home/" + string(repeat('x', 120)) + "/id"
	ks.add("/home/u/.ssh/id", []byte("p w"))
	ks.add(long, []byte("long"))
	if _, ok := KeyPassphrase(dir, token, "Password:"); ok {
		t.Fatal("answered a login password")
	}
	if _, ok := KeyPassphrase(dir, token, "Enter passphrase for key '/home/u/.ssh/other': "); ok {
		t.Fatal("answered for another key")
	}
	if p, ok := KeyPassphrase(dir, token, "Enter passphrase for key '/home/u/.ssh/id': "); !ok || string(p) != "p w" {
		t.Fatalf("%q %v", p, ok)
	}
	if _, ok := KeyPassphrase(dir, token, "Enter passphrase for key '/home/u/.ssh/id': "); ok {
		t.Fatal("answered twice")
	}
	if p, ok := KeyPassphrase(dir, token, "Enter passphrase for key '"+long[:100]+"': "); !ok || string(p) != "long" {
		t.Fatalf("cut name: %q %v", p, ok)
	}
	ks.close()
	if _, err := os.Stat(keySocket(dir, token)); !os.IsNotExist(err) {
		t.Fatal("socket left behind")
	}
}

func repeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
