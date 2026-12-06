package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"tls-in-go/pkg/cert"
)

// newCACmd is the "tls create ca" command.
func newCACmd(configPath *string) *cobra.Command {
	var keyOut, certOut string

	caCmd := &cobra.Command{
		Use:   "ca",
		Short: "Create a CA key and a self-signed CA certificate",
		RunE: func(cmd *cobra.Command, args []string) error {
			config, err := cert.LoadConfig(*configPath)
			if err != nil {
				return err
			}
			if err := cert.CreateCACert(&config.CACert, keyOut, certOut); err != nil {
				return err
			}
			fmt.Printf("CA created\n  key:  %s\n  cert: %s\n", keyOut, certOut)
			return nil
		},
	}

	caCmd.Flags().StringVarP(&keyOut, "key-out", "k", "ca.key", "where to write the CA private key")
	caCmd.Flags().StringVarP(&certOut, "cert-out", "o", "ca.crt", "where to write the CA certificate")
	return caCmd
}
