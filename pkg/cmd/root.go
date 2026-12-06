// Package cmd contains the command line interface (built with Cobra).
package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

// Execute builds the commands and runs the one the user typed.
func Execute() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1) // Cobra has already printed the error
	}
}

func newRootCmd() *cobra.Command {
	var configPath string

	root := &cobra.Command{
		Use:          "tls",
		Short:        "Create a CA and TLS certificates",
		SilenceUsage: true, // on errors, print only the error and not the whole help text
	}
	// a "persistent" flag is available on this command AND on all its sub commands
	root.PersistentFlags().StringVarP(&configPath, "config", "c", "tls.yaml", "path to the config file")

	create := &cobra.Command{
		Use:   "create",
		Short: "Create a CA or a certificate",
	}
	create.AddCommand(newCACmd(&configPath), newCertCmd(&configPath))

	root.AddCommand(create)
	return root
}
