// test-server is a small HTTPS server to try out the certificates we created.
//
//	go run ./cmd/test-server                 -> normal TLS (server proves who it is)
//	go run ./cmd/test-server -mtls           -> mutual TLS (client must prove who it is too)
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	addr := flag.String("addr", ":8443", "address to listen on (443 would need root)")
	certFile := flag.String("cert", "go-demo.localtest.me.crt", "server certificate")
	keyFile := flag.String("key", "go-demo.localtest.me.key", "server private key")
	mtls := flag.Bool("mtls", false, "require clients to present a certificate signed by our CA")
	clientCA := flag.String("client-ca", "ca.crt", "CA that must have signed the client certificates (only used with -mtls)")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", index)
	mux.HandleFunc("/whoami", whoami)

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}

	if *mtls {
		caPEM, err := os.ReadFile(*clientCA)
		if err != nil {
			log.Fatal("cannot read client CA: ", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			log.Fatal("no valid certificate found in ", *clientCA)
		}
		tlsConfig.ClientCAs = pool                            // the CAs we trust for client certificates
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert // no valid client certificate = no connection
	}

	server := &http.Server{Addr: *addr, Handler: mux, TLSConfig: tlsConfig}

	log.Printf("listening on https://localhost%s (mTLS: %v)", *addr, *mtls)
	// the certificate and key are loaded from the files given here
	log.Fatal("ListenAndServeTLS error: ", server.ListenAndServeTLS(*certFile, *keyFile))
}

func index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	fmt.Fprintln(w, "it's working")
}

// whoami shows the identity (common name) of the client, taken from its certificate.
func whoami(w http.ResponseWriter, r *http.Request) {
	// VerifiedChains is only filled when the client sent a certificate that we verified
	if len(r.TLS.VerifiedChains) == 0 {
		fmt.Fprintln(w, "you did not present a client certificate")
		return
	}
	fmt.Fprintf(w, "your common name is %s\n", r.TLS.VerifiedChains[0][0].Subject.CommonName)
}
