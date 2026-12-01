package imapsql

import "io"

// CryptHook is an optional per-user encryption hook wired by zut.no's maddy overlay.
type CryptHook interface {
	WrapWriter(username string, w ExtStoreObj) (ExtStoreObj, error)
	WrapReader(username string, r ExtStoreObj) (ExtStoreObj, error)
	SealMeta(username string, plain []byte) ([]byte, error)
	OpenMeta(username string, stored []byte) ([]byte, error)
	GetSearchCache(username string) any
	SetSearchCache(username string, cache any)
}

// ActiveCryptHook, when non-nil, encrypts message bodies and cached metadata per user.
var ActiveCryptHook CryptHook

func zutWrapWriter(username string, w ExtStoreObj) (ExtStoreObj, error) {
	if ActiveCryptHook == nil {
		return w, nil
	}
	return ActiveCryptHook.WrapWriter(username, w)
}

func zutWrapReader(username string, r ExtStoreObj) (ExtStoreObj, error) {
	if ActiveCryptHook == nil {
		return r, nil
	}
	return ActiveCryptHook.WrapReader(username, r)
}

func zutSealMeta(username string, plain []byte) ([]byte, error) {
	if ActiveCryptHook == nil || len(plain) == 0 {
		return plain, nil
	}
	return ActiveCryptHook.SealMeta(username, plain)
}

func zutOpenMeta(username string, stored []byte) ([]byte, error) {
	if ActiveCryptHook == nil || len(stored) == 0 {
		return stored, nil
	}
	return ActiveCryptHook.OpenMeta(username, stored)
}

// EncryptExisting encrypts all plaintext blobs and cachedHeader/bodyStructure rows
// in the database using each user's public key via ActiveCryptHook.
func (b *Backend) EncryptExisting() (blobsEncrypted, rowsEncrypted int, err error) {
	if ActiveCryptHook == nil {
		return 0, 0, nil
	}
	type row struct {
		mboxID        uint64
		msgID         uint64
		username      string
		extKey        string
		bodyStructure []byte
		cachedHeader  []byte
	}
	qRows, err := b.db.Query(`
		SELECT m.mboxId, m.msgId, u.username, COALESCE(m.extBodyKey, ''), m.bodyStructure, m.cachedHeader
		FROM msgs m
		JOIN mboxes mb ON mb.id = m.mboxId
		JOIN users u ON u.id = mb.uid
	`)
	if err != nil {
		return 0, 0, err
	}
	var items []row
	for qRows.Next() {
		var r row
		if err := qRows.Scan(&r.mboxID, &r.msgID, &r.username, &r.extKey, &r.bodyStructure, &r.cachedHeader); err != nil {
			qRows.Close()
			return 0, 0, err
		}
		items = append(items, r)
	}
	qRows.Close()

	for _, it := range items {
		if it.extKey != "" {
			r, err := b.extStore.Open(it.extKey)
			if err != nil {
				return blobsEncrypted, rowsEncrypted, err
			}
			var hdr [6]byte
			n, _ := io.ReadFull(r, hdr[:])
			if n < 6 || string(hdr[:6]) != "ZUTC1\x00" {
				// Plaintext blob: re-encrypt to a new key and swap.
				newKey, err := randomKey()
				if err != nil {
					r.Close()
					return blobsEncrypted, rowsEncrypted, err
				}
				rawW, err := b.extStore.Create(newKey, -1)
				if err != nil {
					r.Close()
					return blobsEncrypted, rowsEncrypted, err
				}
				encW, err := ActiveCryptHook.WrapWriter(it.username, rawW)
				if err != nil {
					rawW.Close()
					r.Close()
					return blobsEncrypted, rowsEncrypted, err
				}
				if _, err := encW.Write(hdr[:n]); err != nil {
					encW.Close()
					r.Close()
					return blobsEncrypted, rowsEncrypted, err
				}
				if _, err := io.Copy(encW, r); err != nil {
					encW.Close()
					r.Close()
					return blobsEncrypted, rowsEncrypted, err
				}
				r.Close()
				if err := encW.Sync(); err != nil {
					encW.Close()
					return blobsEncrypted, rowsEncrypted, err
				}
				encW.Close()
				if _, err := b.db.Exec(`INSERT INTO extKeys(id, refCount) VALUES (?, 1)`, newKey); err != nil {
					return blobsEncrypted, rowsEncrypted, err
				}
				if _, err := b.db.Exec(`UPDATE msgs SET extBodyKey = ? WHERE mboxId = ? AND msgId = ?`, newKey, it.mboxID, it.msgID); err != nil {
					return blobsEncrypted, rowsEncrypted, err
				}
				_ = b.extStore.Delete([]string{it.extKey})
				_, _ = b.db.Exec(`DELETE FROM extKeys WHERE id = ?`, it.extKey)
				blobsEncrypted++
			} else {
				r.Close()
			}
		}

		needMeta := (len(it.cachedHeader) > 0 && string(it.cachedHeader[:min(6, len(it.cachedHeader))]) != "ZUTC1:") ||
			(len(it.bodyStructure) > 0 && string(it.bodyStructure[:min(6, len(it.bodyStructure))]) != "ZUTC1:")
		if needMeta {
			encHdr, err := ActiveCryptHook.SealMeta(it.username, it.cachedHeader)
			if err != nil {
				return blobsEncrypted, rowsEncrypted, err
			}
			encBS, err := ActiveCryptHook.SealMeta(it.username, it.bodyStructure)
			if err != nil {
				return blobsEncrypted, rowsEncrypted, err
			}
			if _, err := b.db.Exec(`UPDATE msgs SET cachedHeader = ?, bodyStructure = ? WHERE mboxId = ? AND msgId = ?`, encHdr, encBS, it.mboxID, it.msgID); err != nil {
				return blobsEncrypted, rowsEncrypted, err
			}
			rowsEncrypted++
		}
	}
	return blobsEncrypted, rowsEncrypted, nil
}
