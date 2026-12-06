package cert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"

	"tls-in-go/pkg/key"
)

// Size of the RSA keys we generate. 2048 is the common minimum and quick to create.
const keyBits = 2048

// CreateCACert creates a new private key and a SELF-SIGNED CA certificate.
// Self-signed = issuer and subject are the same: the CA vouches for itself.
func CreateCACert(ca *CACert, keyFilePath, caCertFilePath string) error {
	template, err := newTemplate(ca.Serial, ca.ValidForYears, ca.Subject)
	if err != nil {
		return err
	}
	template.IsCA = true // this certificate may sign other certificates
	template.BasicConstraintsValid = true
	template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign

	privateKey, err := key.CreateRSAPrivateKey(keyBits)
	if err != nil {
		return fmt.Errorf("cannot create CA key: %w", err)
	}

	// parent == template and the signing key is its own key => self-signed
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return fmt.Errorf("cannot create CA certificate: %w", err)
	}

	return writeFiles(privateKey, der, keyFilePath, caCertFilePath)
}

// CreateCert creates a new private key and a certificate that is SIGNED BY the CA.
// caKey and caCert are the PEM contents of the CA key and CA certificate files.
func CreateCert(cert *Cert, caKey []byte, caCert []byte, keyFilePath, certFilePath string) error {
	caPrivateKey, err := key.PrivateKeyPemToRSA(caKey)
	if err != nil {
		return fmt.Errorf("cannot use CA key: %w", err)
	}
	caCertParsed, err := PemToX509(caCert)
	if err != nil {
		return fmt.Errorf("cannot use CA certificate: %w", err)
	}
	if !caCertParsed.IsCA {
		return fmt.Errorf("the given CA certificate is not a CA certificate")
	}

	template, err := newTemplate(cert.Serial, cert.ValidForYears, cert.Subject)
	if err != nil {
		return err
	}
	template.DNSNames = cert.DNSNames // the hostnames this certificate is valid for
	template.BasicConstraintsValid = true
	template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	// the certificate can be used by a server AND by a client (needed for mTLS)
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}

	privateKey, err := key.CreateRSAPrivateKey(keyBits)
	if err != nil {
		return fmt.Errorf("cannot create key: %w", err)
	}

	// parent = the CA certificate, signing key = the CA's private key
	der, err := x509.CreateCertificate(rand.Reader, template, caCertParsed, &privateKey.PublicKey, caPrivateKey)
	if err != nil {
		return fmt.Errorf("cannot create certificate: %w", err)
	}

	return writeFiles(privateKey, der, keyFilePath, certFilePath)
}

// newTemplate fills in the fields that CA certificates and normal certificates have in common.
func newTemplate(serial int64, validForYears int, s CertSubject) (*x509.Certificate, error) {
	if serial <= 0 {
		return nil, fmt.Errorf("serial must be greater than 0")
	}
	if validForYears <= 0 {
		return nil, fmt.Errorf("validForYears must be greater than 0")
	}

	now := time.Now()
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			Country:            emptyToNil(s.Country),
			Organization:       emptyToNil(s.Organization),
			OrganizationalUnit: emptyToNil(s.OrganizationalUnit),
			Locality:           emptyToNil(s.Locality),
			Province:           emptyToNil(s.Province),
			StreetAddress:      emptyToNil(s.StreetAddress),
			PostalCode:         emptyToNil(s.PostalCode),
			SerialNumber:       s.SerialNumber,
			CommonName:         s.CommonName,
		},
		NotBefore: now,
		NotAfter:  now.AddDate(validForYears, 0, 0),
	}, nil
}

// emptyToNil: pkix.Name wants []string, but a field missing in the YAML would give "".
// We don't want an empty entry in the certificate, so we return an empty slice instead.
func emptyToNil(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// writeFiles saves the private key and the certificate in PEM format.
func writeFiles(privateKey *rsa.PrivateKey, der []byte, keyFilePath, certFilePath string) error {
	keyPEM := pem.EncodeToMemory(key.RSAPrivateKeyToPEM(privateKey))
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	// 0600 = only the owner can read the private key. Chmod makes sure of it
	// even when the file already existed with other permissions.
	if err := os.WriteFile(keyFilePath, keyPEM, 0600); err != nil {
		return fmt.Errorf("cannot write key file: %w", err)
	}
	if err := os.Chmod(keyFilePath, 0600); err != nil {
		return fmt.Errorf("cannot set key file permissions: %w", err)
	}

	// 0644 = a certificate is public information, everybody may read it
	if err := os.WriteFile(certFilePath, certPEM, 0644); err != nil {
		return fmt.Errorf("cannot write certificate file: %w", err)
	}
	return nil
}
