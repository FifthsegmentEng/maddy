// zut.no patches applied to upstream maddy and go-imap-sql before building.
// Each edit must match exactly once, so an upstream upgrade that moves code fails loudly.
package main

import (
	"fmt"
	"os"
	"strings"
)

func edit(file, from, to string) {
	b, err := os.ReadFile(file)
	if err != nil {
		panic(err)
	}
	src := string(b)
	n := strings.Count(src, from)
	if n != 1 {
		panic(fmt.Sprintf("%s: expected 1 match for %q, found %d", file, from, n))
	}
	if err := os.WriteFile(file, []byte(strings.Replace(src, from, to, 1)), 0644); err != nil {
		panic(err)
	}
}

func main() {
	// ── go-imap-sql: hook per-user encryption into blob & cached metadata read/write ──
	edit("go-imap-sql/mailbox.go",
		"func (b *Backend) processBody(literal imap.Literal) (bodyStruct, cachedHeader []byte, extBodyKey string, err error) {",
		"func (b *Backend) processBody(username string, literal imap.Literal, searchDoc *[]byte) (bodyStruct, cachedHeader []byte, extBodyKey string, err error) {")
	edit("go-imap-sql/mailbox.go",
		"\textWriter, err := b.extStore.Create(extBodyKey, int64(objSize))\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tdefer extWriter.Close()",
		"\textWriter, err := b.extStore.Create(extBodyKey, int64(objSize))\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tdefer extWriter.Close()\n\textWriter, err = zutWrapWriter(username, extWriter)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}")
	edit("go-imap-sql/mailbox.go",
		"\tbodyReader := io.TeeReader(literal, compressW)",
		"\trawTap := &zutLimitedBuf{max: zutMaxRawTap}\n\tbodyReader := io.TeeReader(literal, io.MultiWriter(compressW, rawTap))")
	edit("go-imap-sql/mailbox.go",
		"\tif err := extWriter.Sync(); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (Sync)\")\n\t}\n\n\treturn",
		"\tif err := extWriter.Sync(); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (Sync)\")\n\t}\n\tif bodyStruct, err = zutSealMeta(username, bodyStruct); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (SealMeta bodyStruct)\")\n\t}\n\tif cachedHeader, err = zutSealMeta(username, cachedHeader); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (SealMeta cachedHeader)\")\n\t}\n\tif searchDoc != nil {\n\t\t*searchDoc, err = zutBuildSearchDocFromRaw(username, rawTap.Bytes())\n\t\tif err != nil {\n\t\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (BuildSearchDoc)\")\n\t\t}\n\t}\n\n\treturn")
	edit("go-imap-sql/mailbox.go",
		"bodyStruct, cachedHdr, extBodyKey, err := m.parent.processBody(fullBody)",
		"var searchDoc []byte\n\tbodyStruct, cachedHdr, extBodyKey, err := m.parent.processBody(m.user.username, fullBody, &searchDoc)")
	edit("go-imap-sql/mailbox.go",
		"\tif len(flags) != 0 {\n\t\tparams := m.makeFlagsAddStmtArgs(flags, msgId, msgId)",
		"\tif err = zutSaveSearchDocTx(tx, m.id, msgId, searchDoc); err != nil {\n\t\tm.parent.logMboxErr(m, err, \"CreateMessage (searchDoc)\")\n\t\treturn wrapErr(err, \"CreateMessage (searchDoc)\")\n\t}\n\n\tif len(flags) != 0 {\n\t\tparams := m.makeFlagsAddStmtArgs(flags, msgId, msgId)")

	edit("go-imap-sql/delivery.go",
		"\textKey       string\n\tflags        []string",
		"\textKey       string\n\tsearchDoc    []byte\n\tflags        []string")
	edit("go-imap-sql/delivery.go",
		"bodyStruct, cachedHeader, extBodyKey, err := d.b.processParsedBody(headerBlob.Bytes(), header, bodyReader, bodyLen)",
		"var searchDoc []byte\n\tbodyStruct, cachedHeader, extBodyKey, err := d.b.processParsedBody(mbox.user.username, headerBlob.Bytes(), header, bodyReader, bodyLen, &searchDoc)")
	edit("go-imap-sql/delivery.go",
		"\t\textKey:       extBodyKey,\n\t\tflags:        append([]string(nil), d.flagOverrides[mbox.user.username]...),",
		"\t\textKey:       extBodyKey,\n\t\tsearchDoc:    searchDoc,\n\t\tflags:        append([]string(nil), d.flagOverrides[mbox.user.username]...),")
	edit("go-imap-sql/delivery.go",
		"\t// --- operations that involve flags table ---",
		"\tif err := zutSaveSearchDocTx(tx, mbox.id, msgId, msg.searchDoc); err != nil {\n\t\treturn wrapErrf(err, \"Commit (searchDoc)\")\n\t}\n\n\t// --- operations that involve flags table ---")
	edit("go-imap-sql/delivery.go",
		"func (b *Backend) processParsedBody(headerInput []byte, header textproto.Header, bodyLiteral io.Reader, bodyLen int64) (bodyStruct, cachedHeader []byte, extBodyKey string, err error) {",
		"func (b *Backend) processParsedBody(username string, headerInput []byte, header textproto.Header, bodyLiteral io.Reader, bodyLen int64, searchDoc *[]byte) (bodyStruct, cachedHeader []byte, extBodyKey string, err error) {")
	edit("go-imap-sql/delivery.go",
		"\textWriter, err := b.extStore.Create(extBodyKey, objSize)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}",
		"\textWriter, err := b.extStore.Create(extBodyKey, objSize)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\textWriter, err = zutWrapWriter(username, extWriter)\n\tif err != nil {\n\t\textWriter.Close()\n\t\treturn nil, nil, \"\", err\n\t}")
	edit("go-imap-sql/delivery.go",
		"\tbufferedBody := bufio.NewReader(io.TeeReader(bodyLiteral, compressW))",
		"\tbodyTap := &zutLimitedBuf{max: zutMaxRawTap}\n\tbufferedBody := bufio.NewReader(io.TeeReader(bodyLiteral, io.MultiWriter(compressW, bodyTap)))")
	edit("go-imap-sql/delivery.go",
		"\tbodyStruct, cachedHeader, _, err = extractCachedData(header, bufferedBody)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}",
		"\tbodyStruct, cachedHeader, _, err = extractCachedData(header, bufferedBody)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tif bodyStruct, err = zutSealMeta(username, bodyStruct); err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tif cachedHeader, err = zutSealMeta(username, cachedHeader); err != nil {\n\t\treturn nil, nil, \"\", err\n\t}")
	edit("go-imap-sql/delivery.go",
		"\tif err := extWriter.Close(); err != nil {\n\t\textWriter = nil\n\t\treturn nil, nil, \"\", err\n\t}\n\textWriter = nil",
		"\tif err := extWriter.Close(); err != nil {\n\t\textWriter = nil\n\t\treturn nil, nil, \"\", err\n\t}\n\textWriter = nil\n\tif searchDoc != nil {\n\t\t*searchDoc, err = zutBuildSearchDoc(username, header, bodyTap.Bytes())\n\t\tif err != nil {\n\t\t\treturn nil, nil, \"\", err\n\t\t}\n\t}")

	edit("go-imap-sql/sql.go",
		"\tif err != nil {\n\t\treturn wrapErr(err, \"create table flags\")\n\t}",
		"\tif err != nil {\n\t\treturn wrapErr(err, \"create table flags\")\n\t}\n\t_, err = b.db.Exec(`\n\t\tCREATE TABLE IF NOT EXISTS zut_search_docs (\n\t\t\tmboxId BIGINT NOT NULL,\n\t\t\tmsgId BIGINT NOT NULL,\n\t\t\tdoc BLOB NOT NULL,\n\t\t\tPRIMARY KEY (mboxId, msgId),\n\t\t\tFOREIGN KEY (mboxId, msgId) REFERENCES msgs(mboxId, msgId) ON DELETE CASCADE\n\t\t)`)\n\tif err != nil {\n\t\treturn wrapErr(err, \"create table zut_search_docs\")\n\t}\n\t_, err = b.db.Exec(`\n\t\tCREATE TABLE IF NOT EXISTS zut_sent_dates_v2 (\n\t\t\tmboxId BIGINT NOT NULL,\n\t\t\tmsgId BIGINT NOT NULL,\n\t\t\tsentDate BIGINT NOT NULL,\n\t\t\tPRIMARY KEY (mboxId, msgId),\n\t\t\tFOREIGN KEY (mboxId, msgId) REFERENCES msgs(mboxId, msgId) ON DELETE CASCADE\n\t\t)`)\n\tif err != nil {\n\t\treturn wrapErr(err, \"create table zut_sent_dates_v2\")\n\t}")

	edit("go-imap-sql/search.go",
		"\tneedBody := searchNeedsBody(criteria)\n\trows, err := m.parent.searchFetchNoSeq.Query(m.id)",
		"\tneedBody := searchNeedsBody(criteria)\n\tif needBody && ActiveCryptHook != nil {\n\t\treturn m.zutSearchMessages(uid, criteria)\n\t}\n\trows, err := m.parent.searchFetchNoSeq.Query(m.id)")

	edit("go-imap-sql/fetch.go",
		"\t\tif data.cachedHeaderBlob != nil {\n\t\t\tif err := json.Unmarshal(data.cachedHeaderBlob, &data.cachedHeader); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t}\n\t\tif data.bodyStructureBlob != nil {\n\t\t\tvar stored storedBodyStructure\n\t\t\tif err := json.Unmarshal(data.bodyStructureBlob, &stored); err != nil {",
		"\t\tif data.cachedHeaderBlob != nil {\n\t\t\tdec, err := zutOpenMeta(m.user.username, data.cachedHeaderBlob)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tif err := json.Unmarshal(dec, &data.cachedHeader); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t}\n\t\tif data.bodyStructureBlob != nil {\n\t\t\tdec, err := zutOpenMeta(m.user.username, data.bodyStructureBlob)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tvar stored storedBodyStructure\n\t\t\tif err := json.Unmarshal(dec, &stored); err != nil {")
	edit("go-imap-sql/fetch.go",
		"\trdr, err := m.parent.extStore.Open(extBodyKey)\n\tif err != nil {\n\t\treturn BufferedReadCloser{}, wrapErr(err, \"openBody\")\n\t}",
		"\trdr, err := m.parent.extStore.Open(extBodyKey)\n\tif err != nil {\n\t\treturn BufferedReadCloser{}, wrapErr(err, \"openBody\")\n\t}\n\trdr, err = zutWrapReader(m.user.username, rdr)\n\tif err != nil {\n\t\trdr.Close()\n\t\treturn BufferedReadCloser{}, wrapErr(err, \"openBody\")\n\t}")

	edit("go-imap-sql/sortthread.go",
		"\tif len(msgs) == 0 {\n\t\tif uid {\n\t\t\treturn nil, nil\n\t\t}\n\t\treturn nil, errors.New(\"No messages matched the criteria\")\n\t}",
		"\tif len(msgs) == 0 {\n\t\tif uid {\n\t\t\treturn nil, nil\n\t\t}\n\t\treturn nil, errors.New(\"No messages matched the criteria\")\n\t}\n\tif len(sortCrit) == 1 && sortCrit[0].Field == \"DATE\" && ActiveCryptHook != nil {\n\t\tif sorted, ok := m.zutSortByDate(uid, sortCrit[0].Reverse, msgs); ok {\n\t\t\treturn sorted, nil\n\t\t}\n\t}")
	edit("go-imap-sql/sortthread.go",
		"\t\t\tif err := json.Unmarshal(cachedHeaderBlob, &key.CachedHeader); err != nil {",
		"\t\t\tdecHdr, err := zutOpenMeta(m.user.username, cachedHeaderBlob)\n\t\t\tif err != nil {\n\t\t\t\tm.parent.logMboxErr(m, err, \"headerMetaScan: cachedHeader decrypt\", seqSet)\n\t\t\t\trows.Close()\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tif err := json.Unmarshal(decHdr, &key.CachedHeader); err != nil {")

	// ── maddy: wire keyring into imapsql, IMAP login, and creds create ──
	edit("maddy/internal/storage/imapsql/imapsql.go",
		"\t\"github.com/foxcpp/maddy/internal/updatepipe\"",
		"\t\"github.com/foxcpp/maddy/internal/updatepipe\"\n\t\"github.com/foxcpp/maddy/internal/zutcrypt\"")
	edit("maddy/internal/storage/imapsql/imapsql.go",
		"\tstore.Back, err = imapsql.New(store.driver, dsnStr, ExtBlobStore{Base: store.blobStore}, *store.opts)",
		"\tif zutcrypt.Default.Enabled() {\n\t\timapsql.ActiveCryptHook = zutcrypt.Default\n\t}\n\tstore.Back, err = imapsql.New(store.driver, dsnStr, ExtBlobStore{Base: store.blobStore}, *store.opts)")

	edit("maddy/internal/endpoint/imap/imap.go",
		"\t\"github.com/foxcpp/maddy/internal/auth\"",
		"\t\"github.com/foxcpp/maddy/internal/auth\"\n\t\"github.com/foxcpp/maddy/internal/zutcrypt\"")
	edit("maddy/internal/endpoint/imap/imap.go",
		"\treturn endp.Store.GetOrCreateIMAPAcct(storageUsername)",
		"\tif err := zutcrypt.Default.Unlock(storageUsername, password); err != nil {\n\t\tendp.log.Error(\"zutcrypt unlock failed\", err, \"username\", storageUsername)\n\t\treturn nil, imapbackend.ErrInvalidCredentials\n\t}\n\treturn endp.Store.GetOrCreateIMAPAcct(storageUsername)")

	edit("maddy/internal/cli/ctl/users.go",
		"\t\"github.com/foxcpp/maddy/internal/auth/pass_table\"",
		"\t\"github.com/foxcpp/maddy/internal/auth/pass_table\"\n\t\"github.com/foxcpp/maddy/internal/zutcrypt\"")
	edit("maddy/internal/cli/ctl/users.go",
		"\tif beHash, ok := be.(*pass_table.Auth); ok {\n\t\treturn beHash.CreateUserHash(username, pass, ctx.String(\"hash\"), pass_table.HashOpts{\n\t\t\tBcryptCost: ctx.Int(\"bcrypt-cost\"),\n\t\t})\n\t} else if ctx.IsSet(\"hash\") || ctx.IsSet(\"bcrypt-cost\") {\n\t\treturn cli.Exit(\"Error: --hash cannot be used with non-pass_table credentials DB\", 2)\n\t} else {\n\t\treturn be.CreateUser(username, pass)\n\t}",
		"\tvar err error\n\tif beHash, ok := be.(*pass_table.Auth); ok {\n\t\terr = beHash.CreateUserHash(username, pass, ctx.String(\"hash\"), pass_table.HashOpts{\n\t\t\tBcryptCost: ctx.Int(\"bcrypt-cost\"),\n\t\t})\n\t} else if ctx.IsSet(\"hash\") || ctx.IsSet(\"bcrypt-cost\") {\n\t\treturn cli.Exit(\"Error: --hash cannot be used with non-pass_table credentials DB\", 2)\n\t} else {\n\t\terr = be.CreateUser(username, pass)\n\t}\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn zutcrypt.Default.EnsureKeypair(username, pass)")
	edit("maddy/internal/cli/ctl/users.go",
		"\treturn be.SetUserPassword(username, pass)\n}",
		"\tif err := be.SetUserPassword(username, pass); err != nil {\n\t\treturn err\n\t}\n\treturn zutcrypt.Default.EnsureKeypair(username, pass)\n}")
}
