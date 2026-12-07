# Preparing an OCSPD configuration in TOML

This branch adds an offline converter and configuration checker. The daemon
still reads XML at startup. Keep using the existing XML with `ocspd -c`.

From the source tree, with Python 3 and OCSPD built against OpenSSL 3:

```sh
python3 scripts/ocspd-xml-to-toml /etc/ocspd/ocspd.xml -o ./ocspd.candidate.toml
./src/ocspd/ocspd --check-config ./ocspd.candidate.toml
```

The converter reads the named XML file, the CA XML files in its `caConfigDir`,
and the software token definitions referenced by those files. For legacy
relative paths, pass `--legacy-cwd` with the original service's working
directory. The converted paths are absolute. The converter creates a new file
with owner-only permissions and fails if the output already exists. Omit
`-o` to print the TOML to standard output. It does not copy private keys or
resolve environment variables containing passphrases.

A TOML configuration can also be written by hand:

```toml
[server]
listen = "127.0.0.1:2560"
threads = 5
timeout_seconds = 5

[response]
signature_digest = "SHA256"
include_signer_cert = true
validity_seconds = 300

[revocation]
reload_interval_seconds = 3600
validity_check_interval_seconds = 600
reload_expired = true

[signers.nimas]
certificate = "/etc/ocspd/certs/responder.pem"
private_key = "/etc/ocspd/private/responder.key"
# passphrase_env = "OCSPD_KEY_PASSPHRASE"

[issuers.nimas_v1]
certificate = "/etc/ocspd/certs/nimas-v1.pem"
crl = "/etc/ocspd/crls/nimas-v1.crl"
signer = "nimas"
```

Each issuer refers to a named signer. A signer can serve several issuers if its
certificate is authorized by each of them. Use `certificate_pem` in an issuer
table for an embedded PEM CA certificate.

The checker verifies the settings, reads the local certificate, key and CRL
files, checks that the current signing certificate matches its private key,
verifies direct or delegated OCSP signing authorization for each issuer, and
checks the CRL signature and dates. Certificate and CRL files may be PEM or
DER. Keys may be PEM or unencrypted DER. In handwritten TOML, relative file
paths are interpreted relative to the TOML file. The checker uses the invoking
process's file permissions and does not bind a socket or start the daemon.

Legacy options with no automatic mapping, including hardware tokens, inline
passwords, per-CA certificate overrides, and implicit CRL distribution points,
are reported during conversion. Explicit HTTP(S) CRL URLs are preserved. The
checker requires a local CRL, so check such a candidate using a local copy of
that CA's published CRL in a separate candidate file.

Legacy flags `includeSignerCert`, `includeIssuerCert` and `caCompromised` read a
numeric value with `atoi`. The converted flags preserve the effective value,
including `false` for `yes`. Review the generated flags before using the
candidate with a future TOML runtime.

The TOML parser is [tomlc17](https://github.com/cktan/tomlc17), release
`R261116`, commit `bfc5b9cd953daa07d095dc7e893954b2115ee8e0`. The source files
and [MIT license](../src/ocspd/tomlc17.LICENSE) are included for offline builds.
