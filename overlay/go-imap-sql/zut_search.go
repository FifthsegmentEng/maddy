package imapsql

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"html"
	"io"
	"mime"
	"net/mail"
	"runtime"
	"slices"
	"sort"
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
	zutMaxRawTap     = 256 * 1024 // capture up to 256 KiB of raw message for indexing
	zutMaxIndexText  = 16 * 1024  // store up to 16 KiB of normalized body text per message
	zutBackfillBatch = 250        // SQLite transaction batch size during backfill
	zutBackfillGCCad = 1000       // run runtime.GC() every N backfilled messages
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

type zutPosting struct {
	lastID uint32
	data   []byte
}

type zutMboxIndex struct {
	loadMu   sync.Mutex
	docs     map[uint32][]byte      // msgId -> zlib-compressed JSON doc
	postings map[uint32]*zutPosting // 24-bit trigram -> delta-varint encoded sorted msgIds
}

func newZutMboxIndex(capHint int) *zutMboxIndex {
	return &zutMboxIndex{
		docs:     make(map[uint32][]byte, capHint),
		postings: make(map[uint32]*zutPosting, 32768),
	}
}

// zutUserSearchCache stores zlib-compressed JSON docs plus a delta-varint
// trigram inverted index per mailbox (~45 MB overhead for 33k messages).
type zutUserSearchCache struct {
	mu     sync.RWMutex
	mboxes map[uint64]*zutMboxIndex
}

func newZutUserSearchCache() *zutUserSearchCache {
	return &zutUserSearchCache{
		mboxes: make(map[uint64]*zutMboxIndex),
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

func zutParseDateAny(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := mail.ParseDate(s); err == nil {
		return t, true
	}
	// Strip trailing parenthetical comment like "(UTC)" or "(GMT+01:00)"
	if idx := strings.LastIndex(s, "("); idx > 0 && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(s[:idx])
		if t, err := mail.ParseDate(s); err == nil {
			return t, true
		}
	}
	layouts := []string{
		"Mon, 2 Jan 2006 15:04:05 -0700",
		"2 Jan 2006 15:04:05 -0700",
		"Mon, 2 Jan 2006 15:04:05 MST",
		"2 Jan 2006 15:04:05 MST",
		"Mon, 02 Jan 2006 15:04:05 -0700",
		"02 Jan 2006 15:04:05 -0700",
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		time.RFC3339,
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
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
			if t, ok := zutParseDateAny(f.Value()); ok {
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

type zutUnpacker struct {
	zr      io.ReadCloser
	scratch bytes.Buffer
}

func (u *zutUnpacker) unpack(comp []byte) (*zutSearchDoc, error) {
	br := bytes.NewReader(comp)
	if u.zr == nil {
		zr, err := zlib.NewReader(br)
		if err != nil {
			return nil, err
		}
		u.zr = zr
	} else if r, ok := u.zr.(zlib.Resetter); ok {
		if err := r.Reset(br, nil); err != nil {
			return nil, err
		}
	} else {
		_ = u.zr.Close()
		zr, err := zlib.NewReader(br)
		if err != nil {
			return nil, err
		}
		u.zr = zr
	}
	u.scratch.Reset()
	if _, err := io.Copy(&u.scratch, u.zr); err != nil {
		return nil, err
	}
	var doc zutSearchDoc
	if err := json.Unmarshal(u.scratch.Bytes(), &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func (u *zutUnpacker) close() {
	if u.zr != nil {
		_ = u.zr.Close()
		u.zr = nil
	}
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

var zutIndexedHeaders = []string{"from", "to", "cc", "bcc", "subject", "reply-to"}

func zutIsIndexedHeader(k string) bool {
	lk := strings.ToLower(k)
	for _, h := range zutIndexedHeaders {
		if lk == h {
			return true
		}
	}
	return false
}

func zutExtractUniqueTrigrams(doc *zutSearchDoc, seen map[uint32]uint32, stamp uint32) []uint32 {
	if doc == nil {
		return nil
	}
	var out []uint32
	addStr := func(s string) {
		if len(s) < 3 {
			return
		}
		for i := 0; i <= len(s)-3; i++ {
			tri := uint32(s[i])<<16 | uint32(s[i+1])<<8 | uint32(s[i+2])
			if seen[tri] == stamp {
				continue
			}
			seen[tri] = stamp
			out = append(out, tri)
		}
	}
	for _, h := range zutIndexedHeaders {
		if v := doc.Headers[h]; v != "" {
			addStr(v)
		}
	}
	// Index body text, skipping >48-byte unbroken tokens (base64/tracking URLs).
	body := doc.Body
	if len(body) > 8192 {
		body = body[:8192]
	}
	start := 0
	for i := 0; i <= len(body); i++ {
		if i == len(body) || body[i] == ' ' {
			tok := body[start:i]
			if len(tok) >= 3 && len(tok) <= 48 {
				addStr(tok)
			}
			start = i + 1
		}
	}
	for i := 0; i <= len(body)-3; i++ {
		if body[i] == ' ' || body[i+1] == ' ' || body[i+2] == ' ' {
			tri := uint32(body[i])<<16 | uint32(body[i+1])<<8 | uint32(body[i+2])
			if seen[tri] != stamp {
				seen[tri] = stamp
				out = append(out, tri)
			}
		}
	}
	return out
}

func (idx *zutMboxIndex) addTrigramsMonotonic(msgId uint32, trigrams []uint32, varintBuf *[binary.MaxVarintLen32]byte) {
	for _, tri := range trigrams {
		p := idx.postings[tri]
		if p == nil {
			p = &zutPosting{}
			idx.postings[tri] = p
		}
		if msgId <= p.lastID && p.lastID != 0 {
			continue
		}
		delta := msgId - p.lastID
		p.lastID = msgId
		n := binary.PutUvarint(varintBuf[:], uint64(delta))
		p.data = append(p.data, varintBuf[:n]...)
	}
}

func zutDecodePostings(b []byte) []uint32 {
	if len(b) == 0 {
		return nil
	}
	res := make([]uint32, 0, len(b)/2+1)
	var cur uint32
	for len(b) > 0 {
		delta, n := binary.Uvarint(b)
		if n <= 0 {
			break
		}
		cur += uint32(delta)
		res = append(res, cur)
		b = b[n:]
	}
	return res
}

func zutIntersectSortedPostings(sortedIDs []uint32, postingBytes []byte) []uint32 {
	if len(sortedIDs) == 0 || len(postingBytes) == 0 {
		return nil
	}
	out := sortedIDs[:0]
	i := 0
	var cur uint32
	b := postingBytes
	for len(b) > 0 && i < len(sortedIDs) {
		delta, n := binary.Uvarint(b)
		if n <= 0 {
			break
		}
		cur += uint32(delta)
		b = b[n:]
		for i < len(sortedIDs) && sortedIDs[i] < cur {
			i++
		}
		if i < len(sortedIDs) && sortedIDs[i] == cur {
			out = append(out, cur)
			i++
		}
	}
	return out
}

func zutUnionSorted(a, b []uint32) []uint32 {
	out := make([]uint32, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i] < b[j] {
			out = append(out, a[i])
			i++
		} else if b[j] < a[i] {
			out = append(out, b[j])
			j++
		} else {
			out = append(out, a[i])
			i++
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}

func zutCollectQueryTrigrams(s string, seen map[uint32]struct{}, lists *[][]byte, postings map[uint32]*zutPosting) bool {
	ls := zutCollapseSpace(s)
	if len(ls) < 3 {
		return true
	}
	for i := 0; i <= len(ls)-3; i++ {
		tri := uint32(ls[i])<<16 | uint32(ls[i+1])<<8 | uint32(ls[i+2])
		if _, ok := seen[tri]; ok {
			continue
		}
		seen[tri] = struct{}{}
		p := postings[tri]
		if p == nil || len(p.data) == 0 {
			return false
		}
		*lists = append(*lists, p.data)
	}
	return true
}

// zutQueryCandidates returns (sortedCandidateIDs, narrowed).
// If narrowed is false, the criteria cannot be narrowed by trigrams (e.g. <3 char term or metadata-only).
// If narrowed is true and sortedCandidateIDs is empty, 0 messages can match.
func (idx *zutMboxIndex) queryCandidates(c *imap.SearchCriteria) ([]uint32, bool) {
	seen := make(map[uint32]struct{}, 16)
	var lists [][]byte

	for k, vals := range c.Header {
		if !zutIsIndexedHeader(k) {
			continue
		}
		for _, v := range vals {
			if !zutCollectQueryTrigrams(v, seen, &lists, idx.postings) {
				return nil, true
			}
		}
	}
	for _, s := range c.Body {
		if !zutCollectQueryTrigrams(s, seen, &lists, idx.postings) {
			return nil, true
		}
	}
	for _, s := range c.Text {
		if !zutCollectQueryTrigrams(s, seen, &lists, idx.postings) {
			return nil, true
		}
	}

	var cur []uint32
	narrowed := false
	if len(lists) > 0 {
		sort.Slice(lists, func(i, j int) bool { return len(lists[i]) < len(lists[j]) })
		cur = zutDecodePostings(lists[0])
		for _, p := range lists[1:] {
			cur = zutIntersectSortedPostings(cur, p)
			if len(cur) == 0 {
				return nil, true
			}
		}
		narrowed = true
	}

	for _, pair := range c.Or {
		c0, n0 := idx.queryCandidates(pair[0])
		c1, n1 := idx.queryCandidates(pair[1])
		if n0 && n1 {
			u := zutUnionSorted(c0, c1)
			if !narrowed {
				cur = u
				narrowed = true
			} else {
				// Intersect cur with u (both sorted).
				merged := cur[:0]
				i, j := 0, 0
				for i < len(cur) && j < len(u) {
					if cur[i] < u[j] {
						i++
					} else if u[j] < cur[i] {
						j++
					} else {
						merged = append(merged, cur[i])
						i++
						j++
					}
				}
				cur = merged
			}
			if len(cur) == 0 {
				return nil, true
			}
		}
	}
	return cur, narrowed
}

func zutNeedsDoc(c *imap.SearchCriteria) bool {
	if !c.SentSince.IsZero() || !c.SentBefore.IsZero() {
		return true
	}
	if len(c.Header) > 0 || len(c.Body) > 0 || len(c.Text) > 0 {
		return true
	}
	for _, neg := range c.Not {
		if zutNeedsDoc(neg) {
			return true
		}
	}
	for _, pair := range c.Or {
		if zutNeedsDoc(pair[0]) || zutNeedsDoc(pair[1]) {
			return true
		}
	}
	return false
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
	mboxIdx := cache.mboxes[m.id]
	if mboxIdx == nil {
		mboxIdx = newZutMboxIndex(len(metas))
		cache.mboxes[m.id] = mboxIdx
	}
	cache.mu.Unlock()

	mboxIdx.loadMu.Lock()
	cache.mu.Lock()
	// Prune expunged messages from in-memory doc map.
	for id := range mboxIdx.docs {
		if _, ok := present[id]; !ok {
			delete(mboxIdx.docs, id)
		}
	}
	var missing []zutSearchRowMeta
	for _, r := range metas {
		if _, ok := mboxIdx.docs[r.msgId]; !ok {
			missing = append(missing, r)
		}
	}
	cache.mu.Unlock()

	if len(missing) > 0 {
		type rawDocRow struct {
			id   uint32
			blob []byte
		}
		type loadedItem struct {
			id       uint32
			comp     []byte
			trigrams []uint32
		}

		const loadBatchSize = 500
		loadedSet := make(map[uint32]struct{}, len(missing))
		var varintBuf [binary.MaxVarintLen32]byte
		processed := 0

		processBatch := func(batch []rawDocRow) {
			if len(batch) == 0 {
				return
			}
			out := make([]loadedItem, len(batch))
			okFlags := make([]bool, len(batch))
			workers := min(max(runtime.GOMAXPROCS(0), 1), len(batch))
			var wg sync.WaitGroup
			chunk := (len(batch) + workers - 1) / workers
			for w := 0; w < workers; w++ {
				start := w * chunk
				end := min(start+chunk, len(batch))
				if start >= end {
					break
				}
				wg.Add(1)
				go func(s, e int) {
					defer wg.Done()
					var unpacker zutUnpacker
					defer unpacker.close()
					seen := make(map[uint32]uint32, 2048)
					for i := s; i < e; i++ {
						comp, err := zutOpenMeta(m.user.username, batch[i].blob)
						if err != nil {
							continue
						}
						var trigrams []uint32
						if doc, err := unpacker.unpack(comp); err == nil {
							trigrams = zutExtractUniqueTrigrams(doc, seen, uint32(i+1))
						}
						out[i] = loadedItem{id: batch[i].id, comp: comp, trigrams: trigrams}
						okFlags[i] = true
					}
				}(start, end)
			}
			wg.Wait()

			cache.mu.Lock()
			for i, ok := range okFlags {
				if !ok {
					continue
				}
				it := &out[i]
				mboxIdx.docs[it.id] = it.comp
				mboxIdx.addTrigramsMonotonic(it.id, it.trigrams, &varintBuf)
				loadedSet[it.id] = struct{}{}
			}
			cache.mu.Unlock()

			processed += len(batch)
			if processed%2000 == 0 {
				runtime.GC()
			}
		}

		batch := make([]rawDocRow, 0, loadBatchSize)
		docRows, err := m.parent.db.Query(`SELECT msgId, doc FROM zut_search_docs WHERE mboxId = ? ORDER BY msgId ASC`, m.id)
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
				_, already := mboxIdx.docs[id]
				cache.mu.RUnlock()
				if already {
					continue
				}
				batch = append(batch, rawDocRow{id: id, blob: append([]byte(nil), blob...)})
				if len(batch) >= loadBatchSize {
					processBatch(batch)
					batch = batch[:0]
				}
			}
			docRows.Close()
		}
		if len(batch) > 0 {
			processBatch(batch)
			batch = nil
		}

		// Backfill any messages that still have no row in zut_search_docs, batched in transactions.
		pending := make([]zutPendingDoc, 0, zutBackfillBatch)
		var backfillUnpacker zutUnpacker
		defer backfillUnpacker.close()
		backfillSeen := make(map[uint32]uint32, 2048)
		built := 0
		for _, r := range missing {
			if _, ok := loadedSet[r.msgId]; ok {
				continue
			}
			comp, sealed, err := m.zutBuildCompFromExt(r.compressAlgo, r.extBodyKey)
			if err != nil {
				m.parent.logMboxErr(m, err, "zutSearchMessages: backfill", r.extBodyKey)
				continue
			}
			var trigrams []uint32
			if doc, err := backfillUnpacker.unpack(comp); err == nil {
				trigrams = zutExtractUniqueTrigrams(doc, backfillSeen, uint32(built+1))
			}
			cache.mu.Lock()
			mboxIdx.docs[r.msgId] = comp
			mboxIdx.addTrigramsMonotonic(r.msgId, trigrams, &varintBuf)
			cache.mu.Unlock()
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
	}
	mboxIdx.loadMu.Unlock()

	cache.mu.RLock()
	defer cache.mu.RUnlock()

	needsDoc := zutNeedsDoc(criteria)
	var candSet map[uint32]struct{}
	if needsDoc {
		if candIDs, narrowed := mboxIdx.queryCandidates(criteria); narrowed {
			if len(candIDs) == 0 {
				return nil, nil
			}
			candSet = make(map[uint32]struct{}, len(candIDs))
			for _, id := range candIDs {
				candSet[id] = struct{}{}
			}
		}
	}

	var unpacker zutUnpacker
	defer unpacker.close()
	var res []uint32
	for _, r := range metas {
		if candSet != nil {
			if _, ok := candSet[r.msgId]; !ok {
				continue
			}
		}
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
		if !needsDoc {
			if uid {
				res = append(res, r.msgId)
			} else {
				res = append(res, seqNum)
			}
			continue
		}
		comp := mboxIdx.docs[r.msgId]
		var doc *zutSearchDoc
		if len(comp) > 0 {
			doc, _ = unpacker.unpack(comp)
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

// zutSortByDate sorts msgIds by their email Date header timestamp (zut_sent_dates),
// backfilling any missing rows from zut_search_docs (falling back to msgs.date).
func (m *Mailbox) zutSortByDate(uid bool, reverse bool, msgs []uint32) ([]uint32, bool) {
	if len(msgs) == 0 {
		return nil, true
	}

	dates := make(map[uint32]int64, len(msgs))
	rows, err := m.parent.db.Query(`SELECT msgId, sentDate FROM zut_sent_dates_v2 WHERE mboxId = ?`, m.id)
	if err != nil {
		return nil, false
	}
	for rows.Next() {
		var id uint32
		var ts int64
		if err := rows.Scan(&id, &ts); err == nil {
			dates[id] = ts
		}
	}
	rows.Close()

	var missing []uint32
	for _, id := range msgs {
		if _, ok := dates[id]; !ok {
			missing = append(missing, id)
		}
	}

	if len(missing) > 0 {
		missingSet := make(map[uint32]struct{}, len(missing))
		for _, id := range missing {
			missingSet[id] = struct{}{}
		}

		// Load arrival dates as fallback for any message without SentUnix.
		arrRows, err := m.parent.db.Query(`SELECT msgId, date FROM msgs WHERE mboxId = ?`, m.id)
		if err == nil {
			for arrRows.Next() {
				var id uint32
				var ts int64
				if err := arrRows.Scan(&id, &ts); err == nil {
					if _, need := missingSet[id]; need {
						dates[id] = ts
					}
				}
			}
			arrRows.Close()
		}

		type rawRow struct {
			id   uint32
			blob []byte
		}
		type dateItem struct {
			id uint32
			ts int64
		}
		flushDates := func(items []dateItem) {
			if len(items) == 0 {
				return
			}
			tx, err := m.parent.db.Begin(false)
			if err != nil {
				return
			}
			stmt, err := tx.Prepare(`INSERT OR REPLACE INTO zut_sent_dates_v2(mboxId, msgId, sentDate) VALUES (?, ?, ?)`)
			if err != nil {
				_ = tx.Rollback()
				return
			}
			for _, it := range items {
				_, _ = stmt.Exec(m.id, it.id, it.ts)
			}
			_ = stmt.Close()
			_ = tx.Commit()
		}

		processBatch := func(batch []rawRow) {
			if len(batch) == 0 {
				return
			}
			out := make([]dateItem, len(batch))
			okFlags := make([]bool, len(batch))
			workers := min(max(runtime.GOMAXPROCS(0), 1), len(batch))
			var wg sync.WaitGroup
			chunk := (len(batch) + workers - 1) / workers
			for w := 0; w < workers; w++ {
				start := w * chunk
				end := min(start+chunk, len(batch))
				if start >= end {
					break
				}
				wg.Add(1)
				go func(s, e int) {
					defer wg.Done()
					var unpacker zutUnpacker
					defer unpacker.close()
					for i := s; i < e; i++ {
						comp, err := zutOpenMeta(m.user.username, batch[i].blob)
						if err != nil {
							continue
						}
						doc, err := unpacker.unpack(comp)
						if err != nil {
							continue
						}
						ts := doc.SentUnix
						if ts == 0 {
							if t, ok := zutParseDateAny(doc.Headers["date"]); ok {
								ts = t.Unix()
							}
						}
						if ts == 0 {
							continue
						}
						out[i] = dateItem{id: batch[i].id, ts: ts}
						okFlags[i] = true
					}
				}(start, end)
			}
			wg.Wait()

			var toSave []dateItem
			for i, ok := range okFlags {
				if ok {
					dates[out[i].id] = out[i].ts
					toSave = append(toSave, out[i])
				}
			}
			flushDates(toSave)
		}

		const batchSize = 500
		batch := make([]rawRow, 0, batchSize)
		docRows, err := m.parent.db.Query(`SELECT msgId, doc FROM zut_search_docs WHERE mboxId = ?`, m.id)
		if err == nil {
			for docRows.Next() {
				var id uint32
				var blob []byte
				if err := docRows.Scan(&id, &blob); err != nil {
					continue
				}
				if _, need := missingSet[id]; !need {
					continue
				}
				batch = append(batch, rawRow{id: id, blob: append([]byte(nil), blob...)})
				if len(batch) >= batchSize {
					processBatch(batch)
					batch = batch[:0]
				}
			}
			docRows.Close()
		}
		if len(batch) > 0 {
			processBatch(batch)
		}

		// Save fallback arrival dates for any missing rows that had no SentUnix.
		var fallbackSave []dateItem
		for _, id := range missing {
			if ts, ok := dates[id]; ok {
				fallbackSave = append(fallbackSave, dateItem{id: id, ts: ts})
				if len(fallbackSave) >= 500 {
					flushDates(fallbackSave)
					fallbackSave = fallbackSave[:0]
				}
			}
		}
		flushDates(fallbackSave)
		m.parent.Opts.Log.Printf("zutSortByDate: mbox=%d msgs=%d missing=%d", m.id, len(msgs), len(missing))
	}

	sorted := make([]uint32, len(msgs))
	copy(sorted, msgs)
	sort.Slice(sorted, func(i, j int) bool {
		ti, tj := dates[sorted[i]], dates[sorted[j]]
		if ti != tj {
			if reverse {
				return ti > tj
			}
			return ti < tj
		}
		if reverse {
			return sorted[i] > sorted[j]
		}
		return sorted[i] < sorted[j]
	})

	if !uid {
		out := make([]uint32, 0, len(sorted))
		for _, id := range sorted {
			if seq, ok := m.handle.UidAsSeq(id); ok {
				out = append(out, seq)
			}
		}
		return out, true
	}
	return sorted, true
}
