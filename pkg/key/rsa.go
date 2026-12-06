// Package key creates RSA private keys and converts them to/from PEM.
package key

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

// CreateRSAPrivateKey generates a new RSA private key with n bits (e.g. 2048).
func CreateRSAPrivateKey(n int) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, n)
}

// RSAPrivateKeyToPEM wraps the key in a PEM block ("-----BEGIN RSA PRIVATE KEY-----").
func RSAPrivateKeyToPEM(privateKey *rsa.PrivateKey) *pem.Block {
	return &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	}
}

// PrivateKeyPemToRSA reads a PEM encoded RSA private key.
func PrivateKeyPemToRSA(input []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(input)
	if block == nil {
		return nil, fmt.Errorf("no PEM data found in private key")
	}
	if block.Type != "RSA PRIVATE KEY" {
		return nil, fmt.Errorf("RSA private key is of the wrong type: %s", block.Type)
	}

	parsedKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("unable to parse RSA private key: %w", err)
	}
	return parsedKey, nil
}
