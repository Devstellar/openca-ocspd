# OCSPD configuration in TOML

OCSPD loads TOML from `--sysconfdir/ocspd/ocspd.toml` by default. To use a
different TOML file, pass `-c FILE` or set `OCSPD_CONF`. Earlier XML
configurations must be converted before starting this version. Configurations
already migrated to TOML can be used as they are.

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

On an existing installation, place the validated candidate at
`/etc/ocspd/ocspd.toml` before running `make install` with
`--sysconfdir=/etc`. Set its permissions so the service account can read it.
When that file exists, the installer skips its entire configuration install
step. It also skips the step on XML-only installations so that the original XML is available to
the converter. A fresh installation installs a TOML sample
with file paths to fill in.

For systemd, update the existing unit to pass `-c /etc/ocspd/ocspd.toml`.
For a forking unit that starts OCSPD with `-d`, check the
[PID directory setup](#systemd-forking-services) before restarting the service.
Check the service log for `Loaded TOML configuration` and verify OCSP
responses before retiring the XML.

A TOML configuration can also be written by hand:

```toml
[server]
listen = "127.0.0.1:2560"
threads = 5
timeout_seconds = 5
default_signer = "nimas"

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
certificate is authorized by each of them. If you have more than one signer,
set `server.default_signer` to the signer for requests about unknown issuers.
The converter takes it from the legacy global token. Use `certificate_pem` in an issuer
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
that CA's published CRL in a separate candidate file. At runtime, HTTPS CRL
downloads verify the server certificate and hostname using the system trust
store. Set `SSL_CERT_FILE` for the process to use an alternate CA bundle.
The configured CRL URL sets the permitted origin. OCSPD follows up to five
redirects with the same scheme, host, and effective port. This includes
relative redirects. If a publisher moves its CRL to another host or upgrades
from HTTP to HTTPS, set the issuer's `crl` to the final URL. The download
timeout and 64 MiB response-body budget apply across the entire chain.

OCSPD uses complete, direct CRLs for each issuer. Delta CRLs, CRLs with an
issuing distribution point, and entries with a certificate issuer extension
are rejected. OCSPD also rejects critical CRL or entry extensions it cannot
process. The same admission rules apply to local files and HTTP downloads.

On reload, the signed CRL may be identical to the active one. A replacement
must have an equal or later `thisUpdate` and a higher CRL number. If the
active CRL has no number, a different replacement must have a later
`thisUpdate`. Once a numbered CRL is active, its replacement must also be
numbered. A rejection keeps the previous verified list until it expires.
The comparison uses in-memory state. At startup the first accepted CRL
establishes a new baseline, so protect the configured source across restarts.

Legacy flags `includeSignerCert`, `includeIssuerCert` and `caCompromised` read a
numeric value with `atoi`. The converted flags preserve the effective value,
including `false` for `yes`. Review the generated flags before switching
the service to TOML.

OCSPD accepts SHA-1, SHA-256, SHA-384, and SHA-512 CertIDs by default.
`response.additional_certid_digest` adds a digest such as SHA-224.
`response.signature_digest` selects the digest for signing responses. If it is
omitted, OpenSSL uses the signing key's default. OCSPD embeds the signing
certificate for compatibility with existing clients and uses
`include_issuer_cert` to decide whether to include the rest of the chain.

The TOML parser is [tomlc17](https://github.com/cktan/tomlc17), release
`R261116`, commit `bfc5b9cd953daa07d095dc7e893954b2115ee8e0`. The source files
and [MIT license](../src/ocspd/tomlc17.LICENSE) are included for offline builds.

## PID file

Foreground services (including systemd Type=simple) track the running process
directly. The `pid_file` setting applies to daemon mode (`-d`). Use a private
or system-managed runtime directory owned by root or the starting account.
The PID file must be a regular, singly linked file owned by the starting
account. Neither the file nor its containing directory may be writable by
group or others.

### systemd forking services

For a system unit with `Type=forking`, `PIDFile=/run/ocspd/ocspd.pid`, and
`ExecStart=/usr/sbin/ocspd -c /etc/ocspd/ocspd.toml -d -v`, set
`pid_file = "/run/ocspd/ocspd.pid"` in the existing TOML `[server]` table.
The two PID paths must agree.

When the unit starts OCSPD as root and the TOML selects the `ocspd` user and
group, OCSPD writes the PID as root before switching to `ocspd`. A directory
owned by `ocspd`, even with mode `0700`, fails the starting account's ownership
check and causes a `Cannot write pidfile ...: Permission denied` error.

Save this drop-in as `/etc/systemd/system/ocspd.service.d/runtime-directory.conf`
(create the directory if needed). Systemd will prepare `/run/ocspd` before each
start, including after a reboot.

```ini
[Service]
RuntimeDirectory=ocspd
RuntimeDirectoryMode=0700
```

Run these commands as root to apply the drop-in and check the service.

```sh
systemctl daemon-reload && systemctl restart ocspd.service
systemctl show ocspd.service -p ActiveState -p SubState -p MainPID
stat -c '%U:%G %a %n' /run/ocspd /run/ocspd/ocspd.pid
cat /run/ocspd/ocspd.pid
ps -o pid,euser,egroup,args -p "$(systemctl show -p MainPID --value ocspd.service)"
```

Expect `active/running`, a `root:root` directory with mode `0700`, and a
`root:root` PID file (normally `0644`, subject to the unit's umask). The file
contains systemd's `MainPID`. The process itself runs as `ocspd:ocspd`.

## RFC 9919 response profile

OCSPD uses the RFC 9919 response profile by default. It requires a positive
response validity (300 seconds when omitted) and responder IDs by key
(`responder_id = "keyid"`). Normal
responses include the signer's certificate. The daemon can still answer
requests that use SHA-1 or SHA-512 CertIDs and echo a requested nonce.
Both profiles accept one DER-encoded OCSP nonce of 1 through 128 octets.
Invalid or repeated nonce extensions receive an unsigned `malformedRequest`.

A verified CRL that revokes a delegated signing certificate is activated.
OCSPD logs the revocation and returns an unsigned `unauthorized` for that
issuer. Other issuers continue using their own verified data and signers.
The local configuration check also reports a revoked delegated signer.

If the issuer is unknown or its usable revocation data is unavailable, the
profile returns an unsigned `unauthorized` response with `Cache-Control:
no-store`. Successful responses include `Last-Modified` from the signed
`producedAt` and a strong SHA-256 `ETag` of the DER response. Each signed
`nextUpdate` is capped by the CRL's `nextUpdate` and the signing certificate's
expiration. `Expires` uses the earliest signed `nextUpdate`. The cache
lifetime ends before that date. See [RFC 9919](https://www.rfc-editor.org/rfc/rfc9919.html).

To select the previous behavior, set `profile = "legacy"` in the
`[response]` table. This mode permits `responder_id = "name"` and
`validity_seconds = 0`. It returns `tryLater` when a known issuer's
verified CRL is unavailable.
