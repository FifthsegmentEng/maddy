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
		"func (b *Backend) processBody(username string, literal imap.Literal) (bodyStruct, cachedHeader []byte, extBodyKey string, err error) {")
	edit("go-imap-sql/mailbox.go",
		"\textWriter, err := b.extStore.Create(extBodyKey, int64(objSize))\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tdefer extWriter.Close()",
		"\textWriter, err := b.extStore.Create(extBodyKey, int64(objSize))\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tdefer extWriter.Close()\n\textWriter, err = zutWrapWriter(username, extWriter)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}")
	edit("go-imap-sql/mailbox.go",
		"\tif err := extWriter.Sync(); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (Sync)\")\n\t}\n\n\treturn",
		"\tif err := extWriter.Sync(); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (Sync)\")\n\t}\n\tif bodyStruct, err = zutSealMeta(username, bodyStruct); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (SealMeta bodyStruct)\")\n\t}\n\tif cachedHeader, err = zutSealMeta(username, cachedHeader); err != nil {\n\t\treturn nil, nil, \"\", wrapErr(err, \"CreateMessage (SealMeta cachedHeader)\")\n\t}\n\n\treturn")
	edit("go-imap-sql/mailbox.go",
		"bodyStruct, cachedHdr, extBodyKey, err := m.parent.processBody(fullBody)",
		"bodyStruct, cachedHdr, extBodyKey, err := m.parent.processBody(m.user.username, fullBody)")

	edit("go-imap-sql/delivery.go",
		"bodyStruct, cachedHeader, extBodyKey, err := d.b.processParsedBody(headerBlob.Bytes(), header, bodyReader, bodyLen)",
		"bodyStruct, cachedHeader, extBodyKey, err := d.b.processParsedBody(mbox.user.username, headerBlob.Bytes(), header, bodyReader, bodyLen)")
	edit("go-imap-sql/delivery.go",
		"func (b *Backend) processParsedBody(headerInput []byte, header textproto.Header, bodyLiteral io.Reader, bodyLen int64) (bodyStruct, cachedHeader []byte, extBodyKey string, err error) {",
		"func (b *Backend) processParsedBody(username string, headerInput []byte, header textproto.Header, bodyLiteral io.Reader, bodyLen int64) (bodyStruct, cachedHeader []byte, extBodyKey string, err error) {")
	edit("go-imap-sql/delivery.go",
		"\textWriter, err := b.extStore.Create(extBodyKey, objSize)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}",
		"\textWriter, err := b.extStore.Create(extBodyKey, objSize)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\textWriter, err = zutWrapWriter(username, extWriter)\n\tif err != nil {\n\t\textWriter.Close()\n\t\treturn nil, nil, \"\", err\n\t}")
	edit("go-imap-sql/delivery.go",
		"\tbodyStruct, cachedHeader, _, err = extractCachedData(header, bufferedBody)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}",
		"\tbodyStruct, cachedHeader, _, err = extractCachedData(header, bufferedBody)\n\tif err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tif bodyStruct, err = zutSealMeta(username, bodyStruct); err != nil {\n\t\treturn nil, nil, \"\", err\n\t}\n\tif cachedHeader, err = zutSealMeta(username, cachedHeader); err != nil {\n\t\treturn nil, nil, \"\", err\n\t}")

	edit("go-imap-sql/fetch.go",
		"\t\tif data.cachedHeaderBlob != nil {\n\t\t\tif err := json.Unmarshal(data.cachedHeaderBlob, &data.cachedHeader); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t}\n\t\tif data.bodyStructureBlob != nil {\n\t\t\tvar stored storedBodyStructure\n\t\t\tif err := json.Unmarshal(data.bodyStructureBlob, &stored); err != nil {",
		"\t\tif data.cachedHeaderBlob != nil {\n\t\t\tdec, err := zutOpenMeta(m.user.username, data.cachedHeaderBlob)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tif err := json.Unmarshal(dec, &data.cachedHeader); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t}\n\t\tif data.bodyStructureBlob != nil {\n\t\t\tdec, err := zutOpenMeta(m.user.username, data.bodyStructureBlob)\n\t\t\tif err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tvar stored storedBodyStructure\n\t\t\tif err := json.Unmarshal(dec, &stored); err != nil {")
	edit("go-imap-sql/fetch.go",
		"\trdr, err := m.parent.extStore.Open(extBodyKey)\n\tif err != nil {\n\t\treturn BufferedReadCloser{}, wrapErr(err, \"openBody\")\n\t}",
		"\trdr, err := m.parent.extStore.Open(extBodyKey)\n\tif err != nil {\n\t\treturn BufferedReadCloser{}, wrapErr(err, \"openBody\")\n\t}\n\trdr, err = zutWrapReader(m.user.username, rdr)\n\tif err != nil {\n\t\trdr.Close()\n\t\treturn BufferedReadCloser{}, wrapErr(err, \"openBody\")\n\t}")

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
