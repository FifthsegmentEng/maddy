package ctl

import (
	"fmt"

	maddycli "github.com/foxcpp/maddy/internal/cli"
	"github.com/foxcpp/maddy/internal/storage/imapsql"
	"github.com/foxcpp/maddy/internal/zutcrypt"
	"github.com/urfave/cli/v2"
)

func init() {
	maddycli.AddSubcommand(
		&cli.Command{
			Name:  "zut-encrypt",
			Usage: "Encrypt existing plaintext messages and cached headers using each user's public key",
			Flags: []cli.Flag{
				&cli.StringFlag{
					Name:    "cfg-block",
					Usage:   "Storage configuration block to use",
					EnvVars: []string{"MADDY_CFGBLOCK"},
					Value:   "local_mailboxes",
				},
			},
			Action: func(ctx *cli.Context) error {
				if !zutcrypt.Default.Enabled() {
					return cli.Exit("ZUT_CRYPT_KEYS_DIR is not set", 2)
				}
				be, err := openStorage(ctx)
				if err != nil {
					return err
				}
				defer closeIfNeeded(be)
				st, ok := be.(*imapsql.Storage)
				if !ok {
					return cli.Exit("storage backend is not storage.imapsql", 2)
				}
				blobs, rows, err := st.Back.EncryptExisting()
				if err != nil {
					return err
				}
				fmt.Printf("Encrypted %d message blobs and %d header/structure rows.\n", blobs, rows)
				return nil
			},
		})
}
