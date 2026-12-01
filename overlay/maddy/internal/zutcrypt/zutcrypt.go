package zutcrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	imapsql "github.com/foxcpp/go-imap-sql"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	magicBlob  = "ZUTC1\x00"
	magicMeta  = "ZUTC1:"
	chunkSize  = 64 * 1024
	idleTTL    = 5 * time.Minute
	keyFileVer = byte(1)
)

var (
	ErrLocked      = errors.New("zutcrypt: user private key is locked")
	ErrNoPublicKey = errors.New("zutcrypt: user public key not found")
	ErrCorrupt     = errors.New("zutcrypt: corrupt ciphertext")
)

// Default is the process-wide keyring configured from ZUT_CRYPT_KEYS_DIR.
var Default = NewFromEnv()

type cachedKey struct {
	priv        *ecdh.PrivateKey
	raw         []byte
	lastUsed    time.Time
	searchCache any
}

type Keyring struct {
	dir  string
	mu   sync.RWMutex
	keys map[string]*cachedKey
}

func New(dir string) *Keyring {
	k := &Keyring{
		dir:  dir,
		keys: make(map[string]*cachedKey),
	}
	if dir != "" {
		go k.reaper()
	}
	return k
}

func NewFromEnv() *Keyring {
	return New(strings.TrimSpace(os.Getenv("ZUT_CRYPT_KEYS_DIR")))
}

func (k *Keyring) Enabled() bool {
	return k != nil && k.dir != ""
}

func (k *Keyring) reaper() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		k.mu.Lock()
		for u, ck := range k.keys {
			if now.Sub(ck.lastUsed) > idleTTL {
				zeroBytes(ck.raw)
				delete(k.keys, u)
			}
		}
		k.mu.Unlock()
	}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func userID(username string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	return hex.EncodeToString(sum[:])
}

func (k *Keyring) pubPath(username string) string {
	return filepath.Join(k.dir, userID(username)+".pub")
}

func (k *Keyring) privPath(username string) string {
	return filepath.Join(k.dir, userID(username)+".key.enc")
}

func deriveWrapKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 1, 32)
}

// EnsureKeypair creates an X25519 keypair for username if none exists.
// If it already exists, it is left untouched (idempotent for startup scripts).
func (k *Keyring) EnsureKeypair(username, password string) error {
	if !k.Enabled() {
		return nil
	}
	if err := os.MkdirAll(k.dir, 0700); err != nil {
		return err
	}
	if _, err := os.Stat(k.pubPath(username)); err == nil {
		return nil
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	wrapKey := deriveWrapKey(password, salt)
	defer zeroBytes(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, priv.Bytes(), []byte(strings.ToLower(strings.TrimSpace(username))))

	encBuf := make([]byte, 0, 1+16+12+len(ct))
	encBuf = append(encBuf, keyFileVer)
	encBuf = append(encBuf, salt...)
	encBuf = append(encBuf, nonce...)
	encBuf = append(encBuf, ct...)

	if err := os.WriteFile(k.privPath(username), encBuf, 0600); err != nil {
		return err
	}
	return os.WriteFile(k.pubPath(username), priv.PublicKey().Bytes(), 0644)
}

// Unlock unwraps username's private key using password and caches it in memory.
func (k *Keyring) Unlock(username, password string) error {
	if !k.Enabled() {
		return nil
	}
	data, err := os.ReadFile(k.privPath(username))
	if err != nil {
		if os.IsNotExist(err) {
			if err := k.EnsureKeypair(username, password); err != nil {
				return err
			}
			data, err = os.ReadFile(k.privPath(username))
		}
		if err != nil {
			return err
		}
	}
	if len(data) < 1+16+12+16 || data[0] != keyFileVer {
		return ErrCorrupt
	}
	salt := data[1:17]
	nonce := data[17:29]
	ct := data[29:]

	wrapKey := deriveWrapKey(password, salt)
	defer zeroBytes(wrapKey)

	block, err := aes.NewCipher(wrapKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	raw, err := gcm.Open(nil, nonce, ct, []byte(strings.ToLower(strings.TrimSpace(username))))
	if err != nil {
		return fmt.Errorf("zutcrypt: unlock failed: %w", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		zeroBytes(raw)
		return err
	}

	uid := userID(username)
	k.mu.Lock()
	var prevCache any
	if old, ok := k.keys[uid]; ok {
		zeroBytes(old.raw)
		prevCache = old.searchCache
	}
	k.keys[uid] = &cachedKey{priv: priv, raw: raw, lastUsed: time.Now(), searchCache: prevCache}
	k.mu.Unlock()
	return nil
}

// GetSearchCache returns the user's in-memory search index if their key is unlocked.
func (k *Keyring) GetSearchCache(username string) any {
	uid := userID(username)
	k.mu.Lock()
	defer k.mu.Unlock()
	ck, ok := k.keys[uid]
	if !ok {
		return nil
	}
	ck.lastUsed = time.Now()
	return ck.searchCache
}

// SetSearchCache attaches an in-memory search index to an unlocked user's key entry.
func (k *Keyring) SetSearchCache(username string, cache any) {
	uid := userID(username)
	k.mu.Lock()
	defer k.mu.Unlock()
	ck, ok := k.keys[uid]
	if !ok {
		return
	}
	ck.lastUsed = time.Now()
	ck.searchCache = cache
}

func (k *Keyring) getPrivate(username string) (*ecdh.PrivateKey, error) {
	uid := userID(username)
	k.mu.Lock()
	defer k.mu.Unlock()
	ck, ok := k.keys[uid]
	if !ok {
		return nil, ErrLocked
	}
	ck.lastUsed = time.Now()
	return ck.priv, nil
}

func (k *Keyring) getPublic(username string) (*ecdh.PublicKey, error) {
	b, err := os.ReadFile(k.pubPath(username))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoPublicKey
		}
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(b)
}

func deriveDataKey(shared, ephemPub, userPub []byte) ([]byte, error) {
	h := hkdf.New(sha256.New, shared, ephemPub, append([]byte("zutcrypt-v1:"), userPub...))
	key := make([]byte, 32)
	if _, err := io.ReadFull(h, key); err != nil {
		return nil, err
	}
	return key, nil
}

func chunkNonce(base []byte, idx uint64) []byte {
	n := make([]byte, 12)
	copy(n, base)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], idx)
	for i := 0; i < 8; i++ {
		n[4+i] ^= b[i]
	}
	return n
}

func chunkAAD(idx uint64, final bool) []byte {
	var aad [9]byte
	binary.BigEndian.PutUint64(aad[:8], idx)
	if final {
		aad[8] = 1
	}
	return aad[:]
}

// WrapWriter wraps an ExtStoreObj to stream-encrypt data to username's public key.
func (k *Keyring) WrapWriter(username string, w imapsql.ExtStoreObj) (imapsql.ExtStoreObj, error) {
	if !k.Enabled() {
		return w, nil
	}
	pub, err := k.getPublic(username)
	if err != nil {
		return nil, err
	}
	ephem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephem.ECDH(pub)
	if err != nil {
		return nil, err
	}
	dataKey, err := deriveDataKey(shared, ephem.PublicKey().Bytes(), pub.Bytes())
	zeroBytes(shared)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(dataKey)
	zeroBytes(dataKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	baseNonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, baseNonce); err != nil {
		return nil, err
	}

	hdr := make([]byte, 0, len(magicBlob)+32+12)
	hdr = append(hdr, magicBlob...)
	hdr = append(hdr, ephem.PublicKey().Bytes()...)
	hdr = append(hdr, baseNonce...)
	if _, err := w.Write(hdr); err != nil {
		return nil, err
	}

	return &encWriter{
		under:     w,
		gcm:       gcm,
		baseNonce: baseNonce,
		buf:       make([]byte, 0, chunkSize),
	}, nil
}

type encWriter struct {
	under     imapsql.ExtStoreObj
	gcm       cipher.AEAD
	baseNonce []byte
	buf       []byte
	idx       uint64
	finalized bool
}

func (e *encWriter) Read([]byte) (int, error) { return 0, errors.New("zutcrypt: write-only") }

func (e *encWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		space := chunkSize - len(e.buf)
		if len(p) < space {
			e.buf = append(e.buf, p...)
			break
		}
		e.buf = append(e.buf, p[:space]...)
		p = p[space:]
		if err := e.flushChunk(false); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (e *encWriter) flushChunk(final bool) error {
	ct := e.gcm.Seal(nil, chunkNonce(e.baseNonce, e.idx), e.buf, chunkAAD(e.idx, final))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
	if _, err := e.under.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := e.under.Write(ct); err != nil {
		return err
	}
	e.buf = e.buf[:0]
	e.idx++
	return nil
}

func (e *encWriter) Sync() error {
	if !e.finalized {
		if err := e.flushChunk(true); err != nil {
			return err
		}
		e.finalized = true
	}
	return e.under.Sync()
}

func (e *encWriter) Close() error {
	return e.under.Close()
}

// WrapReader wraps an ExtStoreObj to stream-decrypt data using username's unlocked private key.
// Legacy plaintext blobs (without magicBlob) are passed through transparently.
func (k *Keyring) WrapReader(username string, r imapsql.ExtStoreObj) (imapsql.ExtStoreObj, error) {
	if !k.Enabled() {
		return r, nil
	}
	var peek [6]byte
	n, err := io.ReadFull(r, peek[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if n < len(magicBlob) || string(peek[:n]) != magicBlob {
		return &plainReader{under: r, r: io.MultiReader(bytes.NewReader(peek[:n]), r)}, nil
	}

	var meta [32 + 12]byte
	if _, err := io.ReadFull(r, meta[:]); err != nil {
		return nil, ErrCorrupt
	}
	priv, err := k.getPrivate(username)
	if err != nil {
		return nil, err
	}
	ephemPub, err := ecdh.X25519().NewPublicKey(meta[:32])
	if err != nil {
		return nil, ErrCorrupt
	}
	shared, err := priv.ECDH(ephemPub)
	if err != nil {
		return nil, ErrCorrupt
	}
	dataKey, err := deriveDataKey(shared, ephemPub.Bytes(), priv.PublicKey().Bytes())
	zeroBytes(shared)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(dataKey)
	zeroBytes(dataKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	baseNonce := make([]byte, 12)
	copy(baseNonce, meta[32:])

	return &decReader{
		under:     r,
		gcm:       gcm,
		baseNonce: baseNonce,
	}, nil
}

type plainReader struct {
	under imapsql.ExtStoreObj
	r     io.Reader
}

func (p *plainReader) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *plainReader) Write([]byte) (int, error)   { return 0, errors.New("read-only") }
func (p *plainReader) Sync() error                 { return nil }
func (p *plainReader) Close() error                { return p.under.Close() }

type decReader struct {
	under     imapsql.ExtStoreObj
	gcm       cipher.AEAD
	baseNonce []byte
	idx       uint64
	buf       []byte
	eof       bool
}

func (d *decReader) Write([]byte) (int, error) { return 0, errors.New("read-only") }
func (d *decReader) Sync() error               { return nil }
func (d *decReader) Close() error              { return d.under.Close() }

func (d *decReader) Read(p []byte) (int, error) {
	for len(d.buf) == 0 {
		if d.eof {
			return 0, io.EOF
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(d.under, lenBuf[:]); err != nil {
			return 0, ErrCorrupt
		}
		ctLen := binary.BigEndian.Uint32(lenBuf[:])
		if ctLen < uint32(d.gcm.Overhead()) || ctLen > uint32(chunkSize+d.gcm.Overhead()) {
			return 0, ErrCorrupt
		}
		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(d.under, ct); err != nil {
			return 0, ErrCorrupt
		}
		nonce := chunkNonce(d.baseNonce, d.idx)
		// Try non-final first; if auth fails, try final.
		pt, err := d.gcm.Open(nil, nonce, ct, chunkAAD(d.idx, false))
		if err != nil {
			pt, err = d.gcm.Open(nil, nonce, ct, chunkAAD(d.idx, true))
			if err != nil {
				return 0, ErrCorrupt
			}
			d.eof = true
		}
		d.idx++
		d.buf = pt
		if len(d.buf) == 0 && d.eof {
			return 0, io.EOF
		}
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}

// SealMeta encrypts a metadata JSON blob (cachedHeader / bodyStructure) to UTF-8 "ZUTC1:<base64>".
func (k *Keyring) SealMeta(username string, plain []byte) ([]byte, error) {
	if !k.Enabled() || len(plain) == 0 {
		return plain, nil
	}
	if bytes.HasPrefix(plain, []byte(magicMeta)) {
		return plain, nil
	}
	var buf bytes.Buffer
	w, err := k.WrapWriter(username, &memObj{buf: &buf})
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Sync(); err != nil {
		return nil, err
	}
	enc := base64.StdEncoding.EncodeToString(buf.Bytes())
	return []byte(magicMeta + enc), nil
}

// OpenMeta decrypts a "ZUTC1:<base64>" metadata blob, passing legacy plaintext JSON through.
func (k *Keyring) OpenMeta(username string, stored []byte) ([]byte, error) {
	if !k.Enabled() || !bytes.HasPrefix(stored, []byte(magicMeta)) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(string(stored[len(magicMeta):]))
	if err != nil {
		return nil, ErrCorrupt
	}
	r, err := k.WrapReader(username, &memObj{buf: bytes.NewBuffer(raw)})
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

type memObj struct{ buf *bytes.Buffer }

func (m *memObj) Read(p []byte) (int, error)  { return m.buf.Read(p) }
func (m *memObj) Write(p []byte) (int, error) { return m.buf.Write(p) }
func (m *memObj) Sync() error                 { return nil }
func (m *memObj) Close() error                { return nil }
