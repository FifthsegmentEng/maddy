package imapsql

import (
	"bytes"
	"net/textproto"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap"
)

type mockCryptHook struct {
	mu     sync.Mutex
	caches map[string]any
}

func (m *mockCryptHook) WrapWriter(_ string, w ExtStoreObj) (ExtStoreObj, error) { return w, nil }
func (m *mockCryptHook) WrapReader(_ string, r ExtStoreObj) (ExtStoreObj, error) { return r, nil }
func (m *mockCryptHook) SealMeta(_ string, plain []byte) ([]byte, error) {
	return append([]byte("MOCK:"), plain...), nil
}
func (m *mockCryptHook) OpenMeta(_ string, stored []byte) ([]byte, error) {
	return bytes.TrimPrefix(stored, []byte("MOCK:")), nil
}
func (m *mockCryptHook) GetSearchCache(u string) any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.caches[u]
}
func (m *mockCryptHook) SetSearchCache(u string, c any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.caches == nil {
		m.caches = make(map[string]any)
	}
	m.caches[u] = c
}

func TestZutSearchDocAndMatch(t *testing.T) {
	prev := ActiveCryptHook
	ActiveCryptHook = &mockCryptHook{}
	defer func() { ActiveCryptHook = prev }()

	raw := []byte("From: Alice <alice@example.com>\r\n" +
		"Subject: =?UTF-8?Q?Flight_Ticket_?= =?UTF-8?Q?Confirmation?=\r\n" +
		"Date: Mon, 01 Dec 2026 12:00:00 +0000\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		"<html><head><style>.x{color:red}</style></head>" +
		"<body><p>Hello&nbsp;<b>World</b>!</p>" +
		"<p>Your <span>boarding</span>   pass is ready.</p></body></html>")

	sealed, err := zutBuildSearchDocFromRaw("alice@zut.no", raw)
	if err != nil {
		t.Fatalf("zutBuildSearchDocFromRaw: %v", err)
	}
	doc, err := zutDecodeSearchDoc("alice@zut.no", sealed)
	if err != nil {
		t.Fatalf("zutDecodeSearchDoc: %v", err)
	}

	meta := zutSearchRowMeta{
		msgId:    42,
		dateUnix: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC).Unix(),
		bodyLen:  len(raw),
		flags:    []string{imap.SeenFlag},
	}

	// RFC 2047 subject search + HTML-stripped body search.
	if !zutMatchCriteria(meta, doc, 1, &imap.SearchCriteria{
		Header: textproto.MIMEHeader{"Subject": {"flight ticket confirmation"}},
	}) {
		t.Fatal("expected RFC 2047 subject to match")
	}
	if !zutMatchCriteria(meta, doc, 1, &imap.SearchCriteria{
		Body: []string{"hello world"},
	}) {
		t.Fatal("expected HTML-stripped &nbsp; body to match 'hello world'")
	}
	if !zutMatchCriteria(meta, doc, 1, &imap.SearchCriteria{
		Text: []string{"boarding pass"},
	}) {
		t.Fatal("expected whitespace-collapsed TEXT to match 'boarding pass'")
	}
	if zutMatchCriteria(meta, doc, 1, &imap.SearchCriteria{
		Body: []string{"color:red"},
	}) {
		t.Fatal("expected <style> block to be stripped")
	}

	// Verify Bloom filter + zutUnpacker reuse.
	comp, err := ActiveCryptHook.OpenMeta("alice@zut.no", sealed)
	if err != nil {
		t.Fatalf("OpenMeta: %v", err)
	}
	var unpacker zutUnpacker
	defer unpacker.close()
	for i := 0; i < 3; i++ {
		uDoc, err := unpacker.unpack(comp)
		if err != nil {
			t.Fatalf("unpacker.unpack[%d]: %v", i, err)
		}
		if uDoc.Body != doc.Body {
			t.Fatalf("unpack mismatch: got %q want %q", uDoc.Body, doc.Body)
		}
	}
	bloom := zutComputeBloom(doc)
	if !zutCompileBloomQuery(&imap.SearchCriteria{Body: []string{"boarding pass"}}).mayMatch(&bloom) {
		t.Fatal("expected Bloom filter to match 'boarding pass'")
	}
	if !zutCompileBloomQuery(&imap.SearchCriteria{Header: textproto.MIMEHeader{"Subject": {"Flight Ticket"}}}).mayMatch(&bloom) {
		t.Fatal("expected Bloom filter to match Subject 'Flight Ticket'")
	}
	if zutCompileBloomQuery(&imap.SearchCriteria{Text: []string{"xyzzynonexistent999"}}).mayMatch(&bloom) {
		t.Fatal("expected Bloom filter to reject 'xyzzynonexistent999'")
	}
	if !zutCompileBloomQuery(&imap.SearchCriteria{
		Or: [][2]*imap.SearchCriteria{{
			{Text: []string{"xyzzynonexistent999"}},
			{Body: []string{"boarding"}},
		}},
	}).mayMatch(&bloom) {
		t.Fatal("expected Bloom filter OR query to match")
	}
}
