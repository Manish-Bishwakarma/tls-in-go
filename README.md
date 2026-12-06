# tls-in-go

![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)

A command line tool written in Go that creates its own Certificate Authority (CA), signs server and client certificates with it, and uses them in an HTTPS server and client, including mutual TLS (mTLS).

The project is a hands-on way to understand how TLS trust works before using tools like `openssl`, `mkcert` or cert-manager in real infrastructure.

Detailed walkthrough of the code and concepts: [devops-learning-lab / projects / tls-in-go](https://github.com/Manish-Royan/devops-learning-lab/tree/main/projects/tls-in-go)

---

## Features

- Creates a self-signed root CA from a YAML config (`tls create ca`)
- Creates server or client certificates signed by that CA (`tls create cert --name ...`)
- Puts the hostnames (`dnsNames`) into the certificate, so clients can verify them
- Writes private keys with `0600` permissions (readable by the owner only)
- Test HTTPS server with an optional mTLS mode that requires a client certificate
- Test client that trusts only the CA created by the tool

## Architecture

```mermaid
flowchart LR
    YAML["tls.yaml<br/>certificate definitions"] --> CLI["tls CLI<br/>(Cobra)"]
    CLI -->|"create ca"| CA["ca.key<br/>ca.crt"]
    CA -->|"signs"| CERTS["server and client<br/>.key and .crt files"]
    CERTS --> SERVER["test-server<br/>TLS or mTLS"]
    CA -->|"trusted by"| CLIENT["test-client"]
    CLIENT -->|"HTTPS request"| SERVER
```

The CLI reads `tls.yaml`, creates the CA first, and then signs every other certificate with the CA key. The server presents its certificate to the client, and the client accepts it only when it chains back to the same CA.

## Tech stack

- **Go** with the standard library: `crypto/x509`, `crypto/rsa`, `crypto/tls`, `net/http`
- **Cobra** for the command line interface
- **yaml.v3** for the configuration file

## Quick start

Requires Go 1.22 or newer.

```bash
git clone https://github.com/Manish-Bishwakarma/tls-in-go.git
cd tls-in-go
go mod tidy

go build -o bin/tls ./cmd/tls
go build -o bin/test-server ./cmd/test-server
go build -o bin/test-client ./cmd/test-client

./bin/tls create ca
./bin/tls create cert --name go-demo.localtest.me
./bin/tls create cert --name go-demo-client.localtest.me
```

Start the TLS server and call it:

```bash
./bin/test-server                                  # terminal 1
./bin/test-client                                  # terminal 2
curl --cacert ca.crt https://localhost:8443/
```

Start the server in mTLS mode. Only clients with a certificate from our CA get through:

```bash
./bin/test-server -mtls
./bin/test-client -url https://localhost:8443/whoami \
  -cert go-demo-client.localtest.me.crt -key go-demo-client.localtest.me.key
```

## Project structure

```
cmd/tls/            CLI entry point
cmd/test-server/    HTTPS server (use -mtls to require client certificates)
cmd/test-client/    HTTPS client that trusts only our CA
pkg/cmd/            Cobra commands (root, ca, cert)
pkg/cert/           certificate creation, config loading, PEM helpers
pkg/key/            RSA key generation and PEM conversion
tls.yaml            certificate definitions (names, validity, subject, DNS names)
```

## Limitations

This is a learning project, not production software:

- Private keys are stored unencrypted on disk.
- Serial numbers are set by hand in `tls.yaml`. A real CA tracks them automatically.
- There is no certificate revocation (CRL or OCSP).
- Certificates are not issued by a public CA, so they are only trusted by clients that load `ca.crt`.