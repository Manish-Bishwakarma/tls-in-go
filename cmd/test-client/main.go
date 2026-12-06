// test-client is a small HTTPS client that trusts OUR CA (and only our CA).
//
//	go run ./cmd/test-client                                   -> plain TLS request
//	go run ./cmd/test-client -url https://localhost:8443/whoami \
//	    -cert go-demo-client.localtest.me.crt -key go-demo-client.localtest.me.key   -> mTLS request
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	url := flag.String("url", "https://localhost:8443/", "URL to request")
	caFile := flag.String("ca", "ca.crt", "CA certificate that signed the server certificate")
	certFile := flag.String("cert", "", "client certificate (only for mTLS)")
	keyFile := flag.String("key", "", "client private key (only for mTLS)")
	flag.Parse()

	// The list of CAs we trust. Browsers have a big built-in list; we only trust our own CA.
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatal("cannot read CA certificate: ", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		log.Fatal("no valid certificate found in ", *caFile)
	}
	tlsConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}

	// mTLS: also present our own certificate to the server
	if *certFile != "" || *keyFile != "" {
		clientCert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			log.Fatal("cannot load client certificate and key: ", err)
		}
		tlsConfig.Certificates = []tls.Certificate{clientCert}
	}

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
	}

	resp, err := client.Get(*url)
	if err != nil {
		log.Fatal("request failed: ", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal("cannot read response: ", err)
	}
	fmt.Printf("status: %s\nbody:   %s", resp.Status, body)
}
