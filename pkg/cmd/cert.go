package cmd

import (
	"fmt"
	"os"
	"sort"

	"github.com/spf13/cobra"

	"tls-in-go/pkg/cert"
)

// newCertCmd is the "tls create cert" command.
func newCertCmd(configPath *string) *cobra.Command {
	var name, caKeyPath, caCertPath, keyOut, certOut string

	certCmd := &cobra.Command{
		Use:   "cert",
		Short: "Create a certificate signed by your CA",
		RunE: func(cmd *cobra.Command, args []string) error {
			config, err := cert.LoadConfig(*configPath)
			if err != nil {
				return err
			}

			// look up the certificate by name in the "certs:" section of the config
			certConfig, ok := config.Certs[name]
			if !ok {
				return fmt.Errorf("certificate %q not found in %s, available: %v", name, *configPath, certNames(config))
			}

			// if no output files were given, name them after the certificate
			if keyOut == "" {
				keyOut = name + ".key"
			}
			if certOut == "" {
				certOut = name + ".crt"
			}

			caKey, err := os.ReadFile(caKeyPath)
			if err != nil {
				return fmt.Errorf("cannot read CA key (did you run 'tls create ca'?): %w", err)
			}
			caCert, err := os.ReadFile(caCertPath)
			if err != nil {
				return fmt.Errorf("cannot read CA certificate (did you run 'tls create ca'?): %w", err)
			}

			if err := cert.CreateCert(&certConfig, caKey, caCert, keyOut, certOut); err != nil {
				return err
			}
			fmt.Printf("Certificate created\n  key:  %s\n  cert: %s\n", keyOut, certOut)
			return nil
		},
	}

	certCmd.Flags().StringVarP(&name, "name", "n", "", "name of the certificate in the config file (required)")
	certCmd.Flags().StringVar(&caKeyPath, "ca-key", "ca.key", "CA private key used to sign the certificate")
	certCmd.Flags().StringVar(&caCertPath, "ca-cert", "ca.crt", "CA certificate")
	certCmd.Flags().StringVarP(&keyOut, "key-out", "k", "", "where to write the private key (default <name>.key)")
	certCmd.Flags().StringVarP(&certOut, "cert-out", "o", "", "where to write the certificate (default <name>.crt)")
	_ = certCmd.MarkFlagRequired("name")
	return certCmd
}

// certNames returns the certificate names from the config, sorted, for the error message.
func certNames(config *cert.Config) []string {
	names := make([]string, 0, len(config.Certs))
	for name := range config.Certs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
