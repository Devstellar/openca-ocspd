"""Exercise the daemon with two delegated OCSP signers and local and HTTP CRLs."""

import base64
import contextlib
import datetime
import email.utils
import functools
import grp
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import pwd
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request


def run_openssl(directory, *args):
    return subprocess.run(
        ["openssl", *args], cwd=directory, capture_output=True, text=True, timeout=15
    )


def openssl(directory, *args):
    result = run_openssl(directory, *args)
    output = result.stdout + result.stderr
    if result.returncode:
        raise RuntimeError(output)
    return output


def make_pki(directory, label):
    directory.mkdir()
    openssl(
        directory,
        "req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc",
        "-keyout", "ca.key", "-out", "ca.pem", "-subj", f"/CN=OCSPD integration CA {label}",
        "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    for name in ("leaf", "signer"):
        openssl(
            directory, "req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj",
            f"/CN={label} {name}", "-keyout", f"{name}.key", "-out", f"{name}.csr",
        )

    (directory / "signer.ext").write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=OCSPSigning\n",
        encoding="utf-8",
    )
    openssl(
        directory, "x509", "-req", "-in", "signer.csr", "-CA", "ca.pem",
        "-CAkey", "ca.key", "-set_serial", "1", "-days", "1", "-out", "signer.pem",
        "-extfile", "signer.ext",
    )
    openssl(
        directory, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem",
        "-CAkey", "ca.key", "-set_serial", "2", "-days", "1", "-out", "leaf.pem",
    )
    (directory / "index").touch()
    (directory / "crlnumber").write_text("01\n", encoding="ascii")
    (directory / "ca.cnf").write_text(
        "[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\ncertificate=ca.pem\n"
        "private_key=ca.key\ndefault_md=sha256\ndefault_crl_days=1\ncrlnumber=crlnumber\n",
        encoding="utf-8",
    )
    openssl(directory, "ca", "-config", "ca.cnf", "-gencrl", "-out", "ca.crl")


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass


def config_text(port, sources, *, legacy=False):
    user = json.dumps(pwd.getpwuid(os.getuid()).pw_name)
    group = json.dumps(grp.getgrgid(os.getgid()).gr_name)
    config = (
        f'[server]\nlisten="127.0.0.1:{port}"\nuser={user}\ngroup={group}\n'
        'pid_file="ocspd.pid"\ndefault_signer="ent"\n[response]\nsignature_digest="SHA256"\n'
        '[revocation]\nreload_interval_seconds=0\nvalidity_check_interval_seconds=0\n'
    )
    if legacy:
        config = config.replace("[response]", '[response]\nprofile="legacy"')
    for issuer, source in sources.items():
        config += (
            f'[signers.{issuer}]\ncertificate="{issuer}/signer.pem"\n'
            f'private_key="{issuer}/signer.key"\n[issuers.{issuer}]\n'
            f'certificate="{issuer}/ca.pem"\nsigner="{issuer}"\ncrl={json.dumps(source)}\n'
        )
    return config


@contextlib.contextmanager
def responder(binary, candidate, port, *, env=None):
    log_path = candidate.with_suffix(".log")
    with log_path.open("w") as log:
        proc = subprocess.Popen(
            [binary, "-c", candidate, "-stdout", "-v"], cwd=candidate.parent, env=env,
            stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(50):
                if proc.poll() is not None:
                    raise RuntimeError(log_path.read_text(encoding="utf-8"))
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError(log_path.read_text(encoding="utf-8"))

            yield proc, log_path
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def ocsp_args(digest):
    return ["ocsp", f"-{digest}", "-issuer", "ca.pem", "-cert", "leaf.pem", "-CAfile", "ca.pem"]


def check_response(output, status):
    if "Response verify OK" not in output or f"leaf.pem: {status}" not in output:
        raise RuntimeError(output)


def get_response(directory, url):
    args = ocsp_args("sha256")
    openssl(directory, *args, "-no_nonce", "-reqout", "request.der")
    payload = urllib.parse.quote(base64.b64encode((directory / "request.der").read_bytes()), safe="")
    with urllib.request.urlopen(url + payload, timeout=5) as response:
        if response.headers.get_content_type() != "application/ocsp-response":
            raise RuntimeError("Unexpected content type")
        body = response.read()
        if int(response.headers["Content-Length"]) != len(body):
            raise RuntimeError("Unexpected response length")
        (directory / "response.der").write_bytes(body)
        return response.headers, body


def check_get(directory, url):
    get_response(directory, url)
    args = ocsp_args("sha256")
    check_response(openssl(directory, *args, "-no_nonce", "-respin", "response.der"), "good")


def install_crl(directory, source):
    pending = directory / "ca.pending"
    shutil.copyfile(directory / source, pending)
    pending.replace(directory / "ca.crl")


def reload_crl(proc, log, message):
    offset = log.stat().st_size
    proc.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with log.open("rb") as stream:
            stream.seek(offset)
            output = stream.read().decode()
        if message in output:
            return
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError(log.read_text(encoding="utf-8"))


def expired_crl(directory):
    now = datetime.datetime.now(datetime.timezone.utc)
    last_update = (now - datetime.timedelta(days=2)).strftime("%Y%m%d%H%M%SZ")
    next_update = (now - datetime.timedelta(days=1)).strftime("%Y%m%d%H%M%SZ")
    openssl(
        directory, "ca", "-config", "ca.cnf", "-gencrl", "-out", "expired.crl",
        "-crl_lastupdate", last_update, "-crl_nextupdate", next_update,
    )


def check_ocsp(binary, directory, source):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    ent = directory / "ent"
    vpn = directory / "vpn"
    candidate = directory / "ocspd.toml"
    local_sources = {"ent": "ent/ca.crl", "vpn": "vpn/ca.crl"}
    candidate.write_text(config_text(port, local_sources, legacy=True), encoding="utf-8")
    subprocess.run([binary, "--check-config", candidate], cwd=directory, check=True, timeout=5)
    candidate.write_text(config_text(port, local_sources | {"vpn": source}, legacy=True), encoding="utf-8")

    url = f"http://127.0.0.1:{port}/"
    with responder(binary, candidate, port) as (proc, log):
        for issuer in (ent, vpn):
            check_get(issuer, url)
            for digest in ("sha1", "sha256", "sha384", "sha512"):
                check_response(openssl(issuer, *ocsp_args(digest), "-url", url), "good")

        expired_crl(vpn)
        install_crl(vpn, "expired.crl")
        reload_crl(proc, log, "CRL rejected [CA: vpn, Error: CRL expired]")
        check_response(openssl(vpn, *ocsp_args("sha512"), "-url", url), "good")

        openssl(vpn, "ca", "-config", "ca.cnf", "-revoke", "leaf.pem")
        openssl(vpn, "ca", "-config", "ca.cnf", "-gencrl", "-out", "revoked.crl")
        install_crl(vpn, "revoked.crl")
        reload_crl(proc, log, "CRL loaded and activated successfully [CA: vpn, Entries: 1]")
        check_response(openssl(vpn, *ocsp_args("sha512"), "-url", url), "revoked")
        check_response(openssl(ent, *ocsp_args("sha256"), "-url", url), "good")

    install_crl(vpn, "expired.crl")
    with responder(binary, candidate, port) as (proc, log):
        result = run_openssl(vpn, *ocsp_args("sha512"), "-url", url)
        output = result.stdout + result.stderr
        if not result.returncode or "trylater" not in output.lower():
            raise RuntimeError(output)
        check_response(openssl(ent, *ocsp_args("sha256"), "-url", url), "good")

        install_crl(vpn, "revoked.crl")
        reload_crl(proc, log, "CRL loaded and activated successfully [CA: vpn, Entries: 1]")
        check_response(openssl(vpn, *ocsp_args("sha512"), "-url", url), "revoked")


def check_crl_redirects(binary, directory):
    directory.mkdir()
    issuer = directory / "ent"
    make_pki(issuer, "CRL redirects")
    openssl(issuer, "ca", "-config", "ca.cnf", "-revoke", "leaf.pem")
    openssl(issuer, "ca", "-config", "ca.cnf", "-gencrl", "-out", "ca.crl")
    openssl(issuer, "req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc",
            "-keyout", "server.key", "-out", "server.pem", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost")

    class RedirectHandler(QuietHandler):
        def do_GET(self):
            self.server.visits.append(self.path)
            location = self.server.routes.get(self.path)
            if location is None:
                return super().do_GET()
            codes = {"/start": 300, "/sub/1": 301, "/two": 303, "/three": 307, "/four": 308}
            self.send_response(codes.get(self.path, 302))
            body = b"redirect body"
            self.send_header("Location", location)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    handler = functools.partial(RedirectHandler, directory=issuer)
    env = os.environ | {"SSL_CERT_FILE": str(issuer / "server.pem"), "no_proxy": "*"}
    for scheme in ("http", "https"):
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server, socket.socket() as other:
            if scheme == "https":
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.load_cert_chain(issuer / "server.pem", issuer / "server.key")
                server.socket = tls.wrap_socket(server.socket, server_side=True)
            other.bind(("127.0.0.1", 0))
            other.listen()
            other.setblocking(False)
            base = f"{scheme}://localhost:{server.server_port}"
            server.visits = []
            server.routes = {"/start": "sub/1", "/sub/1": "../two", "/two": base + "/three",
                             "/three": "/four", "/four": "/ca.crl"}
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                with socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    port = reservation.getsockname()[1]
                candidate = directory / "redirect.toml"
                candidate.write_text(config_text(port, {"ent": base + "/start"}))
                args = ocsp_args("sha256") + ["-url", f"http://127.0.0.1:{port}/"]
                with responder(binary, candidate, port, env=env) as (proc, log):
                    check_response(openssl(issuer, *args), "revoked")
                    if server.visits != ["/start", "/sub/1", "/two", "/three", "/four", "/ca.crl"]:
                        raise RuntimeError(f"Unexpected CRL redirect chain {server.visits}")
                    opposite = "http" if scheme == "https" else "https"
                    for location, message in (
                        (f"//localhost:{other.getsockname()[1]}/ca.crl", "different origin"),
                        (f"{scheme}://127.0.0.1:{server.server_port}/ca.crl", "different origin"),
                        (f"{opposite}://localhost:{server.server_port}/ca.crl", "different origin"),
                        ("/extra", "exceeded five redirects"),
                    ):
                        server.routes["/four"] = location
                        server.routes["/extra"] = "/ca.crl"
                        server.visits.clear()
                        reload_crl(proc, log, message)
                        check_response(openssl(issuer, *args), "revoked")
                        if "/ca.crl" in server.visits:
                            raise RuntimeError("CRL fetched after rejected redirect")
                    try:
                        connection, _ = other.accept()
                    except BlockingIOError:
                        pass
                    else:
                        connection.close()
                        raise RuntimeError("CRL client connected to a different port")
            finally:
                server.shutdown()
                thread.join()


def check_crl_admission(binary, directory):
    directory.mkdir()
    issuer = directory / "ent"
    make_pki(issuer, "CRL admission")
    base = (issuer / "ca.cnf").read_text(encoding="utf-8")
    (issuer / "unnumbered.cnf").write_text(base.replace("crlnumber=crlnumber\n", ""), encoding="utf-8")
    now = datetime.datetime.now(datetime.timezone.utc)

    def generate(name, number, minutes_ago, extension=None):
        config = "unnumbered.cnf" if number is None else "ca.cnf"
        if number is not None:
            (issuer / "crlnumber").write_text(f"{number:02x}\n", encoding="ascii")
        options = []
        if extension:
            config = "scope.cnf"
            (issuer / config).write_text(base + "\n[scope]\n" + extension + "\n", encoding="utf-8")
            options = ["-crlexts", "scope"]
        stamp = now - datetime.timedelta(minutes=minutes_ago)
        openssl(issuer, "ca", "-config", config, "-gencrl", "-out", name,
                "-crl_lastupdate", stamp.strftime("%Y%m%d%H%M%SZ"), *options)

    generate("older.crl", 8, 4)
    generate("lower-number.crl", 8, 1)
    generate("same-number.crl", 9, 2)
    generate("older-date.crl", None, 6)
    generate("same-date.crl", None, 3)
    generate("later-unnumbered.crl", None, 1)
    scope_cases = [
        ("delta.crl", "2.5.29.27=critical,ASN1:INTEGER:8", "delta CRL"),
        ("partition.crl", "issuingDistributionPoint=critical,@idp\n[idp]\nonlyuser=TRUE",
         "issuing distribution point"),
        ("critical.crl", "1.2.3.4=critical,ASN1:NULL", "critical CRL extension"),
    ]
    for name, extension, _ in scope_cases:
        generate(name, 10, 1, extension)
    openssl(issuer, "ca", "-config", "ca.cnf", "-revoke", "leaf.pem")
    generate("current.crl", 9, 3)
    generate("current-unnumbered.crl", None, 3)

    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    candidate = directory / "ocspd.toml"
    candidate.write_text(config_text(port, {"ent": "ent/ca.crl"}), encoding="utf-8")
    for name, _, message in scope_cases:
        install_crl(issuer, name)
        result = subprocess.run([binary, "--check-config", candidate], capture_output=True, text=True, timeout=5)
        if result.returncode == 0 or message not in result.stderr:
            raise RuntimeError(result.stdout + result.stderr)

    cases = {
        "current.crl": [(name, message) for name, _, message in scope_cases] + [
            ("same-number.crl", "same revision"), ("later-unnumbered.crl", "lost its CRL number"),
            ("older.crl", "thisUpdate moved backwards"), ("lower-number.crl", "CRL number moved backwards"),
        ],
        "current-unnumbered.crl": [("older-date.crl", "backwards"), ("same-date.crl", "same revision")],
    }
    url = f"http://127.0.0.1:{port}/"
    for active, replacements in cases.items():
        install_crl(issuer, active)
        with responder(binary, candidate, port) as (proc, log):
            reload_crl(proc, log, "CRL loaded and activated successfully")
            for name, message in replacements:
                install_crl(issuer, name)
                reload_crl(proc, log, message)
                check_response(openssl(issuer, *ocsp_args("sha256"), "-url", url), "revoked")


def parsed_ocsp_time(output, label):
    for line in output.splitlines():
        if line.strip().startswith(label + ":"):
            stamp = line.split(":", 1)[1].strip()
            return datetime.datetime.strptime(stamp, "%b %d %H:%M:%S %Y GMT").replace(
                tzinfo=datetime.timezone.utc
            )
    raise RuntimeError(output)


def check_nonauthoritative(directory, url):
    headers, _ = get_response(directory, url)
    result = run_openssl(directory, "ocsp", "-respin", "response.der")
    output = result.stdout + result.stderr
    if not result.returncode or "unauthorized" not in output.lower():
        raise RuntimeError(output)
    if headers.get("Cache-Control") != "no-store" or "ETag" in headers or "Expires" in headers:
        raise RuntimeError(headers)


def check_rfc9919(binary, directory):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    ent = directory / "ent"
    vpn = directory / "vpn"
    candidate = directory / "rfc9919.toml"
    content = config_text(port, {"ent": "ent/ca.crl"})
    for option in ("validity_seconds=0", 'responder_id="name"'):
        invalid = content.replace("[response]", f"[response]\n{option}")
        candidate.write_text(invalid, encoding="utf-8")
        result = subprocess.run(
            [binary, "--check-config", candidate], cwd=directory, capture_output=True, text=True, timeout=5
        )
        if not result.returncode or "rfc9919 requires" not in result.stderr:
            raise RuntimeError(result.stdout + result.stderr)
    candidate.write_text(content, encoding="utf-8")
    subprocess.run([binary, "--check-config", candidate], cwd=directory, check=True, timeout=5)

    url = f"http://127.0.0.1:{port}/"
    with responder(binary, candidate, port):
        headers, body = get_response(ent, url)
        output = openssl(ent, *ocsp_args("sha256"), "-no_nonce", "-respin", "response.der", "-resp_text")
        check_response(output, "good")
        produced = parsed_ocsp_time(output, "Produced At")
        this_update = parsed_ocsp_time(output, "This Update")
        next_update = parsed_ocsp_time(output, "Next Update")
        if next_update - this_update != datetime.timedelta(seconds=300):
            raise RuntimeError(output)
        if email.utils.parsedate_to_datetime(headers["Last-Modified"]) != produced:
            raise RuntimeError(headers)
        if email.utils.parsedate_to_datetime(headers["Expires"]) != next_update:
            raise RuntimeError(headers)
        if headers["ETag"] != '"' + hashlib.sha256(body).hexdigest() + '"':
            raise RuntimeError(headers)
        cache = headers["Cache-Control"].split(", ")
        ttl = (next_update - email.utils.parsedate_to_datetime(headers["Date"])).total_seconds()
        if cache[1:] != ["public", "no-transform", "must-revalidate"] or not cache[0].startswith("max-age="):
            raise RuntimeError(headers)
        if not 0 <= int(cache[0].split("=")[1]) < ttl:
            raise RuntimeError(headers)

        check_response(openssl(ent, *ocsp_args("sha512"), "-url", url), "good")
        check_nonauthoritative(vpn, url)

    expired_crl(ent)
    install_crl(ent, "expired.crl")
    with responder(binary, candidate, port):
        check_nonauthoritative(ent, url)


def check_response_expiration(binary, directory):
    directory.mkdir()
    issuer = directory / "ent"
    make_pki(issuer, "expiry")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    candidate = directory / "ocspd.toml"
    candidate.write_text(config_text(port, {"ent": "ent/ca.crl"}), encoding="utf-8")
    url = f"http://127.0.0.1:{port}/"

    deadline = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    deadline += datetime.timedelta(minutes=3)
    expires = deadline.strftime("%Y%m%d%H%M%SZ")
    with (issuer / "ca.cnf").open("a", encoding="utf-8") as ca_config:
        ca_config.write("serial=serial\nnew_certs_dir=.\npolicy=signer_policy\n"
                        "[signer_policy]\ncommonName=supplied\n")
    (issuer / "serial").write_text("03\n", encoding="utf-8")

    for limiting_input in ("CRL", "signer certificate"):
        crl_dates = ("-crl_nextupdate", expires) if limiting_input == "CRL" else ()
        openssl(issuer, "ca", "-config", "ca.cnf", "-gencrl", "-out", "ca.crl", *crl_dates)
        if limiting_input == "signer certificate":
            openssl(
                issuer, "ca", "-config", "ca.cnf", "-batch", "-notext", "-enddate", expires,
                "-extfile", "signer.ext", "-in", "signer.csr", "-out", "signer.pem",
            )
        with responder(binary, candidate, port):
            headers, _ = get_response(issuer, url)
            output = openssl(
                issuer, *ocsp_args("sha256"), "-no_nonce", "-respin", "response.der", "-resp_text"
            )
            check_response(output, "good")
            if parsed_ocsp_time(output, "Next Update") != deadline:
                raise RuntimeError(f"Expected nextUpdate to match {limiting_input} expiry {deadline}\n{output}")
            if email.utils.parsedate_to_datetime(headers["Expires"]) != deadline:
                raise RuntimeError(headers)
            ttl = (deadline - email.utils.parsedate_to_datetime(headers["Date"])).total_seconds()
            max_age = int(headers["Cache-Control"].split(",", 1)[0].split("=")[1])
            if not 0 <= max_age < ttl:
                raise RuntimeError(headers)


def check_overlapping_requests(binary, directory):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    candidate = directory / "overlap.toml"
    config = config_text(port, {"ent": "ent/ca.crl"})
    candidate.write_text(config.replace("[server]", "[server]\nthreads=1\nmax_connections=2"))
    issuer = directory / "ent"
    args = ocsp_args("sha256") + ["-no_nonce"]
    openssl(issuer, *args, "-reqout", "overlap.der")
    body = (issuer / "overlap.der").read_bytes()
    with responder(binary, candidate, port):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as first:
            # One valid POST is still arriving when a second client completes a GET.
            header = ("POST / HTTP/1.1\r\nHost: localhost\r\n"
                      f"Content-Type: application/ocsp-request\r\nContent-Length: {len(body)}\r\n\r\n")
            first.sendall(header.encode("ascii") + body[:1])
            check_get(issuer, f"http://127.0.0.1:{port}/")
            first.sendall(body[1:])
            with http.client.HTTPResponse(first) as response:
                response.begin()
                if response.status != 200:
                    raise RuntimeError(f"Unexpected overlapping POST status {response.status}")
                (issuer / "overlap-response.der").write_bytes(response.read())
    check_response(openssl(issuer, *args, "-respin", "overlap-response.der"), "good")


def check_http_headers(issuer, port):
    args = ocsp_args("sha256") + ["-no_nonce"]
    openssl(issuer, *args, "-reqout", "headers.der")
    payload = urllib.parse.quote_from_bytes(base64.b64encode((issuer / "headers.der").read_bytes()), safe="")
    cases = (
        ("1.0", [], 200),
        ("1.1", ["Host: localhost"], 200),
        ("1.1", ["Host: [::1]:2560", "X-Note: a\tb"], 200),
        ("1.1", [], 400),
        ("1.1", ["Host: localhost", "Host: localhost"], 400),
        ("1.1", ["Host: [invalid]"], 400),
        ("1.0", ["Host: localhost:abc"], 400),
        ("1.1", ["Host: localhost", "X-Note: a\x7fb"], 400),
    )
    for version, fields, expected in cases:
        lines = [f"GET /{payload} HTTP/{version}", *fields, "", ""]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall("\r\n".join(lines).encode("ascii"))
            with http.client.HTTPResponse(conn) as response:
                response.begin()
                body = response.read()
                if response.status != expected:
                    raise RuntimeError(f"HTTP/{version} {fields!r}: expected {expected}, got {response.status}")
                if expected == 200:
                    (issuer / "response.der").write_bytes(body)
                    check_response(openssl(issuer, *args, "-respin", "response.der"), "good")
                elif body or response.headers.get("Cache-Control") != "no-store":
                    raise RuntimeError("Unexpected HTTP error response")


def check_input_limits(binary, directory):
    issuer = directory / "ent"
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    url = f"http://127.0.0.1:{port}/"
    candidate = directory / "limits.toml"
    for limit, legacy in ((16, False), (2, True)):
        config = config_text(port, {"ent": "ent/ca.crl"}, legacy=legacy)
        if legacy:
            config = config.replace("[response]", f"[response]\nmax_certids={limit}")
        candidate.write_text(config, encoding="utf-8")
        with responder(binary, candidate, port) as (_, log):
            if not legacy:
                check_http_headers(issuer, port)
            serials = [str(n) for n in range(10, 10 + limit - 1)] + [str(1 << 160)]
            args = ["ocsp", "-sha256", "-issuer", "ca.pem", "-CAfile", "ca.pem", "-no_nonce", "-url", url]
            for serial in serials:
                args.extend(["-serial", serial])
            output = openssl(issuer, *args)
            if "Response verify OK" not in output or any(f"{serial}: good" not in output for serial in serials):
                raise RuntimeError(output)
            if "[serial omitted, 21 bytes]" not in log.read_text(encoding="utf-8"):
                raise RuntimeError("Expected bounded serial diagnostic")
            result = run_openssl(issuer, *args, "-serial", "9")
            if "malformedrequest" not in (result.stdout + result.stderr).lower():
                raise RuntimeError("Expected OCSP malformedRequest above batch limit")


def check_version(binary, directory):
    env = os.environ | {"OCSPD_CONF": str(directory / "missing.toml")}
    versions = [
        subprocess.check_output([binary, option], env=env, text=True, timeout=5).strip()
        for option in ("--version", "-V")
    ]
    if versions[0] != versions[1] or not versions[0].startswith("OpenCA OCSPD v"):
        raise RuntimeError(f"Unexpected version output {versions!r}")


def check_client_ip(binary, directory):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    issuer = directory / "ent"
    candidate = directory / "proxy.toml"
    config = config_text(port, {"ent": "ent/ca.crl"})
    args = ocsp_args("sha256") + ["-no_nonce"]
    openssl(issuer, *args, "-reqout", "request.der")
    der = (issuer / "request.der").read_bytes()
    payload = urllib.parse.quote(base64.b64encode(der), safe="")
    forwarded = (("X-Real-IP", "203.0.113.42"),)
    peer_log = "client_ip=127.0.0.1"
    cases = (
        ("", (((), peer_log), (forwarded, peer_log))),
        ('trusted_proxies=["127.0.0.2", "::1"]', ((forwarded, peer_log),)),
        ('trusted_proxies=["127.0.0.1", "::1"]', (
            ((), peer_log),
            (forwarded, "client_ip=203.0.113.42 peer_ip=127.0.0.1"),
            ((("x-real-ip", "2001:0db8::42"),), "client_ip=2001:db8::42 peer_ip=127.0.0.1"),
            ((("X-Real-IP", "unknown"),), peer_log),
            ((("X-Real-IP", "203.0.113.42, 203.0.113.43"),), peer_log),
            (forwarded + forwarded, peer_log),
        )),
    )
    invalid = config.replace("[server]", '[server]\ntrusted_proxies=["localhost"]')
    candidate.write_text(invalid, encoding="utf-8")
    result = subprocess.run(
        [binary, "--check-config", candidate], cwd=directory, capture_output=True, text=True, timeout=5
    )
    if not result.returncode or "trusted_proxies" not in result.stderr:
        raise RuntimeError(result.stdout + result.stderr)

    for setting, requests in cases:
        candidate.write_text(config.replace("[server]", f"[server]\n{setting}"), encoding="utf-8")
        with responder(binary, candidate, port) as (_, log):
            for headers, expected in requests:
                for method in ("GET", "POST"):
                    offset = log.stat().st_size
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as connection:
                        connection.putrequest(method, "/" + payload if method == "GET" else "/")
                        for name, value in headers:
                            connection.putheader(name, value)
                        if method == "POST":
                            connection.putheader("Content-Type", "application/ocsp-request")
                            connection.putheader("Content-Length", str(len(der)))
                        connection.endheaders(der if method == "POST" else None)
                        response = connection.getresponse()
                        if response.status != 200:
                            raise RuntimeError(f"Unexpected HTTP status {response.status}")
                        (issuer / "response.der").write_bytes(response.read())
                    check_response(openssl(issuer, *args, "-respin", "response.der"), "good")
                    lines = log.read_bytes()[offset:].decode("utf-8").splitlines()
                    if not any(line.startswith("valid certificate status ") and line.endswith(" " + expected)
                               for line in lines):
                        raise RuntimeError(f"Expected {expected!r} in {lines!r}")


def der(tag, content):
    length = len(content)
    if length < 128:
        prefix = bytes([length])
    else:
        size = length.to_bytes((length.bit_length() + 7) // 8, "big")
        prefix = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + prefix + content


def sequence_content(data):
    start = 2 + (data[1] & 127 if data[1] & 128 else 0)
    content = data[start:]
    if der(0x30, content) != data:
        raise ValueError("Expected one DER sequence")
    return content


def check_nonce_limits(issuer, url):
    args = ocsp_args("sha256") + ["-no_nonce"]
    openssl(issuer, *args, "-reqout", "plain.der")
    request_list = sequence_content(sequence_content((issuer / "plain.der").read_bytes()))
    nonce_oid = bytes.fromhex("06092b0601050507300102")
    for length, repeats in ((0, 1), (1, 1), (32, 1), (127, 1), (128, 1), (129, 1), (32, 2)):
        nonce = der(4, bytes(range(length)))
        ext = der(0x30, nonce_oid + der(4, nonce))
        request = der(0x30, der(0x30, request_list + der(0xa2, der(0x30, ext * repeats))))
        post = urllib.request.Request(url, data=request, headers={"Content-Type": "application/ocsp-request"})
        with urllib.request.urlopen(post, timeout=5) as reply:
            (issuer / "response.der").write_bytes(reply.read())
        if 1 <= length <= 128 and repeats == 1:
            output = openssl(issuer, *args, "-respin", "response.der", "-resp_text")
            check_response(output, "good")
            if ext not in (issuer / "response.der").read_bytes():
                raise RuntimeError("Missing echoed nonce")
        else:
            result = run_openssl(issuer, "ocsp", "-respin", "response.der")
            if "malformedrequest" not in (result.stdout + result.stderr).lower():
                raise RuntimeError(result.stdout + result.stderr)


def check_security_controls(binary, directory):
    directory.mkdir()
    issuer = directory / "ent"
    make_pki(issuer, "delegated")
    make_pki(directory / "vpn", "independent")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    url = f"http://127.0.0.1:{port}/"
    candidate = directory / "ocspd.toml"
    config = config_text(port, {"ent": "ent/ca.crl", "vpn": "vpn/ca.crl"})
    candidate.write_text(config)
    pidfile = directory / "ocspd.pid"
    with responder(binary, candidate, port) as (proc, log):
        if pidfile.exists():
            raise RuntimeError("Foreground service created a PID file")
        check_nonce_limits(issuer, url)
        openssl(issuer, "ca", "-config", "ca.cnf", "-revoke", "signer.pem")
        openssl(issuer, "ca", "-config", "ca.cnf", "-gencrl", "-out", "new.crl")
        install_crl(issuer, "new.crl")
        reload_crl(proc, log, "Delegated OCSP signer revoked")
        check_nonauthoritative(issuer, url)
        check_get(directory / "vpn", url)
    checked = subprocess.run([binary, "--check-config", candidate], capture_output=True, text=True, timeout=5)
    if not checked.returncode or "delegated OCSP signer revoked" not in checked.stderr:
        raise RuntimeError(checked.stdout + checked.stderr)
    candidate.write_text(config_text(port, {"ent": "ent/ca.crl"}, legacy=True))
    with responder(binary, candidate, port):
        check_nonauthoritative(issuer, url)
        check_nonauthoritative(directory / "vpn", url)

    def daemon():
        return subprocess.run([binary, "-c", candidate, "-d"], cwd=directory,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)

    sentinel = directory / "existing"
    sentinel.write_text("unchanged")
    pidfile.symlink_to(sentinel)
    if daemon().returncode == 0 or sentinel.read_text() != "unchanged":
        raise RuntimeError("Unsafe PID symlink accepted")
    pidfile.unlink()
    os.link(sentinel, pidfile)
    if daemon().returncode == 0 or sentinel.read_text() != "unchanged":
        raise RuntimeError("Unsafe multiply linked PID file accepted")
    pidfile.unlink()
    runtime = directory / "shared-run"
    runtime.mkdir()
    runtime.chmod(0o777)
    candidate.write_text(config.replace('pid_file="ocspd.pid"', 'pid_file="shared-run/ocspd.pid"'))
    if daemon().returncode == 0 or (runtime / "ocspd.pid").exists():
        raise RuntimeError("Unsafe PID directory accepted")
    candidate.write_text(config)
    pidfile.write_text("999999999\n")
    if daemon().returncode:
        raise RuntimeError("Daemon could not replace a stale PID")
    child = int(pidfile.read_text())
    try:
        check_nonauthoritative(issuer, url)
    finally:
        os.kill(child, signal.SIGTERM)


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as path:
        directory = pathlib.Path(path)
        check_version(binary, directory)
        for label in ("ent", "vpn"):
            make_pki(directory / label, label)

        handler = functools.partial(QuietHandler, directory=directory / "vpn")
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                check_ocsp(binary, directory, f"http://127.0.0.1:{server.server_port}/ca.crl")
            finally:
                server.shutdown()
                thread.join()
        check_overlapping_requests(binary, directory)
        check_client_ip(binary, directory)
        check_input_limits(binary, directory)
        check_rfc9919(binary, directory)
        check_response_expiration(binary, directory / "expiration")
        check_crl_redirects(binary, directory / "redirects")
        check_crl_admission(binary, directory / "admission")
        check_security_controls(binary, directory / "security")

    print("OCSP GET and POST, both issuers, revocation, expired CRL and reload verified")
    print("Default RFC 9919 cache headers, config validation, and unauthorized responses verified")
    print("Signed nextUpdate and HTTP cache lifetime capped by CRL and signer expiration")
    print("Overlapping GET and POST verified with a single signing worker")
    print("HTTP/1.0 and HTTP/1.1 headers, OCSP batch limits, and bounded serial logging verified")
    print("Direct and proxied client IP logging verified for HTTP GET and POST")
    print("HTTP and HTTPS CRL redirects stay on origin and preserve revoked status on failure")
    print("CRL scope and monotonic replacement checks preserve revoked status")
    print("Delegated signer revocation, PID file handling, and nonce limits verified")


if __name__ == "__main__":
    main()
