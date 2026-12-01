package zutcrypt

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

func TestRoundTripStreamAndMeta(t *testing.T) {
	dir := t.TempDir()
	k := New(dir)

	if err := k.EnsureKeypair("alice@zut.no", "s3cr3t"); err != nil {
		t.Fatalf("EnsureKeypair: %v", err)
	}
	// Idempotent second call.
	if err := k.EnsureKeypair("alice@zut.no", "s3cr3t"); err != nil {
		t.Fatalf("EnsureKeypair(2): %v", err)
	}

	// Wrong password must fail unlock.
	if err := k.Unlock("alice@zut.no", "wrong"); err == nil {
		t.Fatal("expected unlock with wrong password to fail")
	}

	// Seal while locked (simulating SMTP delivery while logged out).
	plain := make([]byte, 200*1024+13) // > 3 chunks
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	w, err := k.WrapWriter("alice@zut.no", &memObj{buf: &wire})
	if err != nil {
		t.Fatalf("WrapWriter: %v", err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	_ = w.Close()

	// Reading while locked must fail with ErrLocked.
	if _, err := k.WrapReader("alice@zut.no", &memObj{buf: bytes.NewBuffer(wire.Bytes())}); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked, got %v", err)
	}

	// Unlock and decrypt.
	if err := k.Unlock("alice@zut.no", "s3cr3t"); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	r, err := k.WrapReader("alice@zut.no", &memObj{buf: bytes.NewBuffer(wire.Bytes())})
	if err != nil {
		t.Fatalf("WrapReader: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("decrypted stream does not match plaintext")
	}

	// Tampered ciphertext must fail.
	tampered := append([]byte(nil), wire.Bytes()...)
	tampered[len(tampered)-5] ^= 0xff
	r2, err := k.WrapReader("alice@zut.no", &memObj{buf: bytes.NewBuffer(tampered)})
	if err != nil {
		t.Fatalf("WrapReader(tampered): %v", err)
	}
	if _, err := io.ReadAll(r2); err == nil {
		t.Fatal("expected tampered ciphertext to fail")
	}

	// Legacy plaintext fallback.
	legacy := []byte("From: a@b\r\nSubject: old\r\n\r\nhello")
	rp, err := k.WrapReader("alice@zut.no", &memObj{buf: bytes.NewBuffer(legacy)})
	if err != nil {
		t.Fatalf("WrapReader(legacy): %v", err)
	}
	gotLegacy, err := io.ReadAll(rp)
	if err != nil || !bytes.Equal(gotLegacy, legacy) {
		t.Fatalf("legacy fallback failed: %v", err)
	}

	// Metadata seal/open + legacy JSON fallback.
	metaPlain := []byte(`{"Subject":["Secret"]}`)
	sealed, err := k.SealMeta("alice@zut.no", metaPlain)
	if err != nil {
		t.Fatalf("SealMeta: %v", err)
	}
	if bytes.Contains(sealed, []byte("Secret")) {
		t.Fatal("sealed metadata leaked plaintext")
	}
	opened, err := k.OpenMeta("alice@zut.no", sealed)
	if err != nil || !bytes.Equal(opened, metaPlain) {
		t.Fatalf("OpenMeta: %v", err)
	}
	openedLegacy, err := k.OpenMeta("alice@zut.no", metaPlain)
	if err != nil || !bytes.Equal(openedLegacy, metaPlain) {
		t.Fatalf("OpenMeta(legacy): %v", err)
	}
}

func TestSearchCacheLifecycle(t *testing.T) {
	dir := t.TempDir()
	k := New(dir)
	if err := k.EnsureKeypair("alice@zut.no", "s3cr3t"); err != nil {
		t.Fatalf("EnsureKeypair: %v", err)
	}

	// Locked: GetSearchCache must return nil and SetSearchCache must be a no-op.
	if got := k.GetSearchCache("alice@zut.no"); got != nil {
		t.Fatalf("expected nil cache while locked, got %v", got)
	}
	k.SetSearchCache("alice@zut.no", "should-not-stick")
	if err := k.Unlock("alice@zut.no", "s3cr3t"); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if got := k.GetSearchCache("alice@zut.no"); got != nil {
		t.Fatalf("expected nil cache after locked SetSearchCache, got %v", got)
	}

	// Unlocked: SetSearchCache persists across GetSearchCache and re-Unlock.
	k.SetSearchCache("alice@zut.no", "idx-v1")
	if got := k.GetSearchCache("alice@zut.no"); got != "idx-v1" {
		t.Fatalf("expected idx-v1, got %v", got)
	}
	if err := k.Unlock("alice@zut.no", "s3cr3t"); err != nil {
		t.Fatalf("Unlock(2): %v", err)
	}
	if got := k.GetSearchCache("alice@zut.no"); got != "idx-v1" {
		t.Fatalf("expected idx-v1 preserved on re-unlock, got %v", got)
	}
}
