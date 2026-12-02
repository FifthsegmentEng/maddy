package imapsql

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"database/sql"
	"encoding/json"
	"html"
	"io"
	"mime"
	"net/mail"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/textproto"
)

const (
	zutMaxRawTap      = 256 * 1024 // capture up to 256 KiB of raw message for indexing
	zutMaxIndexText   = 16 * 1024  // store up to 16 KiB of normalized body text per message
	zutBackfillBatch  = 250        // SQLite transaction batch size during backfill
	zutBackfillGCCad  = 1000       // run runtime.GC() every N backfilled messages
)

// zutLimitedBuf captures up to max bytes written to it while always returning len(p), nil
// so io.TeeReader never fails or stalls the main stream.
type zutLimitedBuf struct {
	buf bytes.Buffer
	max int
}

func (l *zutLimitedBuf) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (l *zutLimitedBuf) Bytes() []byte {
	return l.buf.Bytes()
}

type zutSearchDoc struct {
	SentUnix int64             `json:"s,omitempty"`
	Headers  map[string]string `json:"h,omitempty"`
	AllHdrs  string            `json:"a,omitempty"`
	Body     string            `json:"b,omitempty"`
}

// zutUserSearchCache stores zlib-compressed JSON docs per (mboxId, msgId)
// to keep in-memory footprint minimal (~1 KB/msg) for 30k+ message mailboxes.
type zutUserSearchCache struct {
	mu     sync.RWMutex
	mboxes map[uint64]map[uint32][]byte
}

func newZutUserSearchCache() *zutUserSearchCache {
	return &zutUserSearchCache{
		mboxes: make(map[uint64]map[uint32][]byte),
	}
}

var zutWordDecoder = mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		if message.CharsetReader != nil {
			r, err := message.CharsetReader(charset, input)
			if err == nil {
				return r, nil
			}
		}
		return input, nil
	},
}

func zutDecodeHeaderVal(v string) string {
	if dec, err := zutWordDecoder.DecodeHeader(v); err == nil {
		return dec
	}
	return v
}

func zutCollapseSpace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		inSpace = false
	}
	return strings.TrimSpace(b.String())
}

// zutStripHTML removes <script>/<style> blocks and HTML tags, then unescapes entities.
func zutStripHTML(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inTag := false
	skipTag := ""
	lower := strings.ToLower(s)
	i := 0
	for i < len(s) {
		if skipTag != "" {
			endTag := "</" + skipTag
			idx := strings.Index(lower[i:], endTag)
			if idx < 0 {
				break
			}
			i += idx + len(endTag)
			if gt := strings.IndexByte(s[i:], '>'); gt >= 0 {
				i += gt + 1
			}
			skipTag = ""
			b.WriteByte(' ')
			continue
		}
		if s[i] == '<' {
			if strings.HasPrefix(lower[i:], "<script") && (len(lower[i:]) == 7 || !isTagNameChar(lower[i+7])) {
				skipTag = "script"
				i += 7
				continue
			}
			if strings.HasPrefix(lower[i:], "<style") && (len(lower[i:]) == 6 || !isTagNameChar(lower[i+6])) {
				skipTag = "style"
				i += 6
				continue
			}
			inTag = true
			b.WriteByte(' ')
			i++
			continue
		}
		if inTag {
			if s[i] == '>' {
				inTag = false
			}
			i++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return html.UnescapeString(b.String())
}

func isTagNameChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func zutExtractTextParts(ent *message.Entity, plainOut, htmlOut *strings.Builder, depth int) {
	if ent == nil || depth > 8 {
		return
	}
	if plainOut.Len() >= zutMaxIndexText && htmlOut.Len() >= zutMaxIndexText {
		return
	}
	if mr := ent.MultipartReader(); mr != nil {
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			zutExtractTextParts(part, plainOut, htmlOut, depth+1)
		}
		return
	}
	mt, _, err := ent.Header.ContentType()
	if err != nil {
		mt = "text/plain"
	}
	mt = strings.ToLower(mt)
	if !strings.HasPrefix(mt, "text/") {
		return
	}
	var target *strings.Builder
	if mt == "text/html" {
		target = htmlOut
	} else {
		target = plainOut
	}
	rem := zutMaxIndexText - target.Len()
	if rem <= 0 {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(ent.Body, int64(rem*2)))
	if err != nil && len(raw) == 0 {
		return
	}
	text := string(raw)
	if mt == "text/html" {
		text = zutStripHTML(text)
	}
	norm := zutCollapseSpace(text)
	if norm == "" {
		return
	}
	if target.Len() > 0 {
		target.WriteByte(' ')
	}
	if len(norm) > rem {
		norm = norm[:rem]
	}
	target.WriteString(norm)
}

func zutBuildSearchDocFromRaw(username string, raw []byte) ([]byte, error) {
	br := bufio.NewReader(bytes.NewReader(raw))
	hdr, err := textproto.ReadHeader(br)
	if err != nil {
		hdr = textproto.Header{}
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(br, zutMaxRawTap))
	return zutBuildSearchDoc(username, hdr, bodyBytes)
}

func zutBuildSearchDoc(username string, hdr textproto.Header, bodyBytes []byte) ([]byte, error) {
	if ActiveCryptHook == nil {
		return nil, nil
	}
	doc := zutSearchDoc{
		Headers: make(map[string]string),
	}
	var allHdrs strings.Builder
	for f := hdr.Fields(); f.Next(); {
		k := strings.ToLower(strings.TrimSpace(f.Key()))
		v := zutCollapseSpace(zutDecodeHeaderVal(f.Value()))
		if k == "date" && doc.SentUnix == 0 {
			if t, err := mail.ParseDate(strings.TrimSpace(f.Value())); err == nil {
				doc.SentUnix = t.Unix()
			}
		}
		if prev, ok := doc.Headers[k]; ok && prev != "" {
			if v != "" {
				doc.Headers[k] = prev + "\n" + v
			}
		} else {
			doc.Headers[k] = v
		}
		if allHdrs.Len() > 0 {
			allHdrs.WriteByte('\n')
		}
		allHdrs.WriteString(k)
		allHdrs.WriteString(": ")
		allHdrs.WriteString(v)
	}
	doc.AllHdrs = allHdrs.String()

	var plainOut, htmlOut strings.Builder
	ent, err := message.New(message.Header{Header: hdr}, bytes.NewReader(bodyBytes))
	if err == nil {
		zutExtractTextParts(ent, &plainOut, &htmlOut, 0)
	} else if len(bodyBytes) > 0 {
		limit := min(len(bodyBytes), zutMaxIndexText)
		plainOut.WriteString(zutCollapseSpace(zutStripHTML(string(bodyBytes[:limit]))))
	}

	switch {
	case plainOut.Len() > 0 && htmlOut.Len() > 0:
		combined := plainOut.String() + " " + htmlOut.String()
		if len(combined) > zutMaxIndexText {
			combined = combined[:zutMaxIndexText]
		}
		doc.Body = combined
	case plainOut.Len() > 0:
		doc.Body = plainOut.String()
	default:
		doc.Body = htmlOut.String()
	}

	rawJSON, err := json.Marshal(&doc)
	if err != nil {
		return nil, err
	}
	var comp bytes.Buffer
	zw := zlib.NewWriter(&comp)
	if _, err := zw.Write(rawJSON); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return zutSealMeta(username, comp.Bytes())
}

func zutUnpackDoc(comp []byte, scratch *bytes.Buffer) (*zutSearchDoc, error) {
	zr, err := zlib.NewReader(bytes.NewReader(comp))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	scratch.Reset()
	if _, err := io.Copy(scratch, zr); err != nil {
		return nil, err
	}
	var doc zutSearchDoc
	if err := json.Unmarshal(scratch.Bytes(), &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func zutDecodeSearchDoc(username string, stored []byte) (*zutSearchDoc, error) {
	comp, err := zutOpenMeta(username, stored)
	if err != nil {
		return nil, err
	}
	var scratch bytes.Buffer
	return zutUnpackDoc(comp, &scratch)
}

func zutSaveSearchDocTx(tx *sql.Tx, mboxID uint64, msgID uint32, doc []byte) error {
	if len(doc) == 0 {
		return nil
	}
	_, err := tx.Exec(`INSERT OR REPLACE INTO zut_search_docs(mboxId, msgId, doc) VALUES (?, ?, ?)`, mboxID, msgID, doc)
	return err
}

// zutBuildCompFromExt opens and indexes a single message, returning (zlibBytes, sealedBytes, err).
func (m *Mailbox) zutBuildCompFromExt(compressAlgo, extBodyKey string) ([]byte, []byte, error) {
	bufferedBody, err := m.openBody(true, compressAlgo, extBodyKey)
	if err != nil {
		return nil, nil, err
	}
	defer bufferedBody.Close()

	hdr, err := textproto.ReadHeader(bufferedBody.Reader)
	if err != nil {
		hdr = textproto.Header{}
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(bufferedBody.Reader, zutMaxRawTap))
	if err != nil && len(bodyBytes) == 0 {
		return nil, nil, err
	}
	sealed, err := zutBuildSearchDoc(m.user.username, hdr, bodyBytes)
	if err != nil {
		return nil, nil, err
	}
	comp, err := zutOpenMeta(m.user.username, sealed)
	if err != nil {
		return nil, nil, err
	}
	return comp, sealed, nil
}

type zutSearchRowMeta struct {
	msgId        uint32
	dateUnix     int64
	bodyLen      int
	extBodyKey   string
	compressAlgo string
	flags        []string
}

type zutPendingDoc struct {
	msgId  uint32
	sealed []byte
}

func (m *Mailbox) zutFlushBackfill(batch []zutPendingDoc) {
	if len(batch) == 0 {
		return
	}
	tx, err := m.parent.db.Begin(false)
	if err != nil {
		for _, item := range batch {
			_, _ = m.parent.db.Exec(`INSERT OR REPLACE INTO zut_search_docs(mboxId, msgId, doc) VALUES (?, ?, ?)`, m.id, item.msgId, item.sealed)
		}
		return
	}
	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO zut_search_docs(mboxId, msgId, doc) VALUES (?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return
	}
	for _, item := range batch {
		_, _ = stmt.Exec(m.id, item.msgId, item.sealed)
	}
	_ = stmt.Close()
	_ = tx.Commit()
}

func (m *Mailbox) zutSearchMessages(uid bool, criteria *imap.SearchCriteria) ([]uint32, error) {
	var cache *zutUserSearchCache
	if raw := ActiveCryptHook.GetSearchCache(m.user.username); raw != nil {
		cache, _ = raw.(*zutUserSearchCache)
	}
	if cache == nil {
		cache = newZutUserSearchCache()
		ActiveCryptHook.SetSearchCache(m.user.username, cache)
	}

	rows, err := m.parent.searchFetchNoSeq.Query(m.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var metas []zutSearchRowMeta
	present := make(map[uint32]struct{})
	for rows.Next() {
		var r zutSearchRowMeta
		var flagStr string
		if err := rows.Scan(&r.msgId, &r.dateUnix, &r.bodyLen, &r.extBodyKey, &r.compressAlgo, &flagStr); err != nil {
			return nil, err
		}
		if flagStr != "" {
			r.flags = strings.Split(flagStr, flagsSep)
		}
		metas = append(metas, r)
		present[r.msgId] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	cache.mu.Lock()
	mboxDocs := cache.mboxes[m.id]
	if mboxDocs == nil {
		mboxDocs = make(map[uint32][]byte, len(metas))
		cache.mboxes[m.id] = mboxDocs
	}
	// Prune expunged messages from in-memory cache.
	for id := range mboxDocs {
		if _, ok := present[id]; !ok {
			delete(mboxDocs, id)
		}
	}
	var missing []zutSearchRowMeta
	for _, r := range metas {
		if _, ok := mboxDocs[r.msgId]; !ok {
			missing = append(missing, r)
		}
	}
	cache.mu.Unlock()

	if len(missing) > 0 {
		loaded := make(map[uint32][]byte, len(missing))
		docRows, err := m.parent.db.Query(`SELECT msgId, doc FROM zut_search_docs WHERE mboxId = ?`, m.id)
		if err == nil {
			for docRows.Next() {
				var id uint32
				var blob []byte
				if err := docRows.Scan(&id, &blob); err != nil {
					continue
				}
				if _, ok := present[id]; !ok {
					continue
				}
				cache.mu.RLock()
				_, already := mboxDocs[id]
				cache.mu.RUnlock()
				if already {
					continue
				}
				if comp, err := zutOpenMeta(m.user.username, blob); err == nil {
					loaded[id] = comp
				}
			}
			docRows.Close()
		}

		// Backfill any messages that still have no row in zut_search_docs, batched in transactions.
		pending := make([]zutPendingDoc, 0, zutBackfillBatch)
		built := 0
		for _, r := range missing {
			if _, ok := loaded[r.msgId]; ok {
				continue
			}
			comp, sealed, err := m.zutBuildCompFromExt(r.compressAlgo, r.extBodyKey)
			if err != nil {
				m.parent.logMboxErr(m, err, "zutSearchMessages: backfill", r.extBodyKey)
				continue
			}
			loaded[r.msgId] = comp
			if len(sealed) > 0 {
				pending = append(pending, zutPendingDoc{msgId: r.msgId, sealed: sealed})
				if len(pending) >= zutBackfillBatch {
					m.zutFlushBackfill(pending)
					pending = pending[:0]
				}
			}
			built++
			if built%zutBackfillGCCad == 0 {
				runtime.GC()
			}
		}
		if len(pending) > 0 {
			m.zutFlushBackfill(pending)
		}

		if len(loaded) > 0 {
			cache.mu.Lock()
			for id, comp := range loaded {
				mboxDocs[id] = comp
			}
			cache.mu.Unlock()
		}
	}

	cache.mu.RLock()
	defer cache.mu.RUnlock()

	var scratch bytes.Buffer
	var res []uint32
	for _, r := range metas {
		var seqNum uint32
		if !uid {
			var ok bool
			seqNum, ok = m.handle.UidAsSeq(r.msgId)
			if !ok {
				continue
			}
		}
		if !zutMatchMetaOnly(r, seqNum, criteria) {
			continue
		}
		var doc *zutSearchDoc
		if comp := mboxDocs[r.msgId]; len(comp) > 0 {
			doc, _ = zutUnpackDoc(comp, &scratch)
		}
		if zutMatchCriteria(r, doc, seqNum, criteria) {
			if uid {
				res = append(res, r.msgId)
			} else {
				res = append(res, seqNum)
			}
		}
	}
	return res, nil
}

func zutSameOrAfterDay(t, ref time.Time) bool {
	ty, tm, td := t.UTC().Date()
	ry, rm, rd := ref.UTC().Date()
	if ty != ry {
		return ty > ry
	}
	if tm != rm {
		return tm > rm
	}
	return td >= rd
}

func zutBeforeDay(t, ref time.Time) bool {
	ty, tm, td := t.UTC().Date()
	ry, rm, rd := ref.UTC().Date()
	if ty != ry {
		return ty < ry
	}
	if tm != rm {
		return tm < rm
	}
	return td < rd
}

// zutMatchMetaOnly checks top-level metadata criteria without decompressing the search doc.
// Criteria inside Not/Or are evaluated later by zutMatchCriteria.
func zutMatchMetaOnly(meta zutSearchRowMeta, seqNum uint32, c *imap.SearchCriteria) bool {
	if c.SeqNum != nil && !c.SeqNum.Contains(seqNum) {
		return false
	}
	if c.Uid != nil && !c.Uid.Contains(meta.msgId) {
		return false
	}
	internalDate := time.Unix(meta.dateUnix, 0)
	if !c.Since.IsZero() && !zutSameOrAfterDay(internalDate, c.Since) {
		return false
	}
	if !c.Before.IsZero() && !zutBeforeDay(internalDate, c.Before) {
		return false
	}
	if c.Larger != 0 && uint32(meta.bodyLen) <= c.Larger {
		return false
	}
	if c.Smaller != 0 && uint32(meta.bodyLen) >= c.Smaller {
		return false
	}
	for _, f := range c.WithFlags {
		if !slices.Contains(meta.flags, f) {
			return false
		}
	}
	for _, f := range c.WithoutFlags {
		if slices.Contains(meta.flags, f) {
			return false
		}
	}
	return true
}

func zutMatchCriteria(meta zutSearchRowMeta, doc *zutSearchDoc, seqNum uint32, c *imap.SearchCriteria) bool {
	if !zutMatchMetaOnly(meta, seqNum, c) {
		return false
	}

	if !c.SentSince.IsZero() || !c.SentBefore.IsZero() {
		sentUnix := meta.dateUnix
		if doc != nil && doc.SentUnix != 0 {
			sentUnix = doc.SentUnix
		}
		sentDate := time.Unix(sentUnix, 0)
		if !c.SentSince.IsZero() && !zutSameOrAfterDay(sentDate, c.SentSince) {
			return false
		}
		if !c.SentBefore.IsZero() && !zutBeforeDay(sentDate, c.SentBefore) {
			return false
		}
	}

	if len(c.Header) > 0 || len(c.Body) > 0 || len(c.Text) > 0 {
		if doc == nil {
			return false
		}
		for k, vals := range c.Header {
			lk := strings.ToLower(k)
			hval, ok := doc.Headers[lk]
			if !ok {
				return false
			}
			for _, v := range vals {
				if v != "" && !strings.Contains(hval, zutCollapseSpace(v)) {
					return false
				}
			}
		}
		for _, s := range c.Body {
			if !strings.Contains(doc.Body, zutCollapseSpace(s)) {
				return false
			}
		}
		for _, s := range c.Text {
			ls := zutCollapseSpace(s)
			if !strings.Contains(doc.AllHdrs, ls) && !strings.Contains(doc.Body, ls) {
				return false
			}
		}
	}

	for _, neg := range c.Not {
		if zutMatchCriteria(meta, doc, seqNum, neg) {
			return false
		}
	}
	for _, pair := range c.Or {
		if !zutMatchCriteria(meta, doc, seqNum, pair[0]) && !zutMatchCriteria(meta, doc, seqNum, pair[1]) {
			return false
		}
	}
	return true
}
