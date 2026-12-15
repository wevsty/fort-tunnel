# fort-tunnel

> Chinese version: [docs/README_zh_cn.md](docs/README_zh_cn.md)

fort-tunnel is a **secure access proxy** for sensitive ports such as SSH and RDP.
It places the real service behind an authenticated and optionally encrypted tunnel, reducing the scan and brute-force exposure caused by directly publishing a port.
It can also wrap a non-encrypted service in a secure encrypted tunnel.

```text
client application
   │
   ▼
[fort-tunnel client mode] ── ASP / ASPTLS / HASP / HASPTLS / TLS ──▶ [fort-tunnel server mode] ──▶ real service
```

## Project advantages

- [x] Security-first design and development.
- [x] Optional authentication in front of network traffic, preventing unauthenticated traffic from probing or reaching backend resources.
- [x] Optional traffic encryption.
- [x] Multi-user friendly.
- [x] Go's memory safety guarantees predictable memory behavior.
- [x] Static analysis enforced in CI.
- [x] Close to 100% code statement coverage.
- [x] Built and published from source by GitHub Actions, with traceable build runs.

## Protocols

| Protocol | Authentication | Encryption | Description |
| --- | --- | --- | --- |
| `tcp` | none | none | Plain TCP forwarding |
| `asp` | yes | none | User authentication only; suits backends that already encrypt, such as SSH |
| `asptls` | yes | TLS 1.3 | User authentication plus data encryption |
| `hasp` | yes | none | Clock-independent HASP handshake authentication only |
| `hasptls` | yes | TLS 1.3 | Clock-independent HASP authentication plus data encryption |
| `tls` | none | TLS 1.3 | Transparent TLS; adds TLS to services that do not support it |

## Operating modes

### Server

The server listens on a public or restricted address and forwards connections to the real backend after authentication and decryption:

```text
public client → fort-tunnel (server mode) → 127.0.0.1:22
```

### Client

The client listens on a local port and sends local application connections to the server over ASP/ASPTLS:

```text
local application → fort-tunnel (client mode) → fort-tunnel (server mode) → real service
```

## Building

Go 1.27.5 or a later compatible version is required.

```bash
go build ./...
go test ./...
```

### Test coverage

```bash
$ go test ./... -cover
        fort-tunnel                       coverage: 0.0% of statements
ok      fort-tunnel/cmd                   coverage: 100.0% of statements
ok      fort-tunnel/internal/access       coverage: 100.0% of statements
ok      fort-tunnel/internal/asp          coverage: 100.0% of statements
ok      fort-tunnel/internal/asptls       coverage: 100.0% of statements
ok      fort-tunnel/internal/auth         coverage: 100.0% of statements
ok      fort-tunnel/internal/config       coverage: 100.0% of statements
ok      fort-tunnel/internal/hashspec     coverage: 100.0% of statements
ok      fort-tunnel/internal/hasp         coverage: 100.0% of statements
ok      fort-tunnel/internal/hasptls      coverage: 100.0% of statements
ok      fort-tunnel/internal/identity     coverage: 100.0% of statements
ok      fort-tunnel/internal/limit        coverage: 100.0% of statements
ok      fort-tunnel/internal/logging      coverage: 100.0% of statements
ok      fort-tunnel/internal/netutil      coverage: 100.0% of statements
ok      fort-tunnel/internal/proxy        coverage: 100.0% of statements
ok      fort-tunnel/internal/tlsidentity  coverage: 100.0% of statements
ok      fort-tunnel/internal/tlsproxy     coverage: 100.0% of statements
ok      fort-tunnel/internal/tlsupgrade   coverage: 100.0% of statements
ok      fort-tunnel/internal/ttlcache     coverage: 100.0% of statements
ok      fort-tunnel/internal/tunnel       coverage: 100.0% of statements
ok      fort-tunnel/internal/version      coverage: 100.0% of statements
```

## Quick start

1. Copy and edit the example configurations:

```bash
cp example/server.yaml /etc/fort-tunnel/server.yaml
cp example/client.yaml /etc/fort-tunnel/client.yaml
```

2. Replace `RAND_SECRET` in both files with a high-entropy PSK of at least 32 bytes (for example, the output of
   `fort-tunnel rand`), and make sure both sides use the same `USER_NAME`, secret and `hash_algorithm`.

3. Start the server and the client:

```bash
fort-tunnel run --config "/etc/fort-tunnel/server.yaml"
fort-tunnel run --config "/etc/fort-tunnel/client.yaml"
```

## Configuration

See the fully annotated examples:

- [`example/server.yaml`](example/server.yaml)
- [`example/client.yaml`](example/client.yaml)

### Generating a random secret

`fort-tunnel rand` uses `crypto/rand` to generate random bytes suitable as a `USER_INPUT_SECRET`:

```bash
# 32 bytes by default, standard base64 output
fort-tunnel rand

# explicit length and encoding
fort-tunnel rand --base64 32
fort-tunnel rand 32 --hex
```

The default length is 32 bytes and the default encoding is base64; `--hex` switches to hexadecimal; lengths below 32 bytes produce a warning on stderr.

### Self-signed certificates

In transparent TLS mode the client verifies both the certificate chain and the host name by default.
A self-signed certificate without a SAN matching the `connect` host name or `tls.server_name` will fail the handshake.

Available options:

- Reissue the certificate with the correct SAN and set `tls.server_name` (recommended).
- Configure only `tls.cert_hash`: verify by fingerprint only, skipping the host name and system roots; the configuration must be updated whenever the certificate rotates.
- Configure `tls.ca_file` plus `tls.skip_server_name_verify: true`: the certificate chain is still verified but the host name check is skipped; a WARN is logged at startup.

### Obtaining `tls.cert_hash`

`cert_hash` is the SHA-256 fingerprint of the server **certificate DER**, not a hash of the PEM file itself.

```bash
# prints a colon-separated fingerprint; copy the value after "="
openssl x509 -in server.crt -noout -fingerprint -sha256

# or print lowercase hex without colons
openssl x509 -in server.crt -outform DER | sha256sum

# if the certificate file is in DER format
openssl x509 -inform DER -in server.crt -noout -fingerprint -sha256
```

Both of the following forms can be used directly for `cert_hash`:

```yaml
cert_hash: "AB:CD:EF:..."
cert_hash: "sha256:abcdef..."
```

## fail2ban support

Key log lines that can be parsed:

```text
[WARN] asp authentication failure: event=auth_failure remote_ip=192.0.1.10 protocol=asp reason=bad_hmac
[WARN] hasp authentication failure: event=auth_failure remote_ip=192.0.1.11 protocol=hasp reason=bad_hmac
[WARN] tls handshake failure: event=tls_handshake_failure remote_ip=2001:db8::1 protocol=asptls reason=handshake_failed
[WARN] ip blocked: event=ip_blocked remote_ip=192.0.1.10 prefix=192.0.1.10/32 duration=5m0s reason=asp_authentication_failure
```

Example filter:

```ini
[Definition]
failregex = ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] asp authentication failure: .*remote_ip=<HOST>.*$
            ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] hasp authentication failure: .*remote_ip=<HOST>.*$
            ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] tls handshake failure: .*remote_ip=<HOST>.*$
ignoreregex =
```

## Documentation

- [`docs/spec/protocol_asp.md`](docs/spec/protocol_asp.md): the ASP protocol
- [`docs/spec/protocol_asp_tls.md`](docs/spec/protocol_asp_tls.md): the ASPTLS protocol
- [`docs/spec/protocol_hasp.md`](docs/spec/protocol_hasp.md): the HASP protocol
- [`docs/spec/protocol_hasp_tls.md`](docs/spec/protocol_hasp_tls.md): the HASPTLS protocol

## License

[MIT](LICENSE)
