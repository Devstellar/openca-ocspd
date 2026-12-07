"""Exercise the daemon with two delegated OCSP signers and local and HTTP CRLs."""

import base64
import contextlib
import datetime
import functools
import grp
import http.server
import json
import os
import pathlib
import pwd
import shutil
import signal
import socket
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
    (directory / "ca.cnf").write_text(
        "[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\ncertificate=ca.pem\n"
        "private_key=ca.key\ndefault_md=sha256\ndefault_crl_days=1\n",
        encoding="utf-8",
    )
    openssl(directory, "ca", "-config", "ca.cnf", "-gencrl", "-out", "ca.crl")


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass


def config_text(port, sources):
    user = json.dumps(pwd.getpwuid(os.getuid()).pw_name)
    group = json.dumps(grp.getgrgid(os.getgid()).gr_name)
    config = (
        f'[server]\nlisten="127.0.0.1:{port}"\nuser={user}\ngroup={group}\n'
        'pid_file="ocspd.pid"\ndefault_signer="ent"\n[response]\nsignature_digest="SHA256"\n'
        '[revocation]\nreload_interval_seconds=0\nvalidity_check_interval_seconds=0\n'
    )
    for issuer, source in sources.items():
        config += (
            f'[signers.{issuer}]\ncertificate="{issuer}/signer.pem"\n'
            f'private_key="{issuer}/signer.key"\n[issuers.{issuer}]\n'
            f'certificate="{issuer}/ca.pem"\nsigner="{issuer}"\ncrl={json.dumps(source)}\n'
        )
    return config


@contextlib.contextmanager
def responder(binary, candidate, port):
    log_path = candidate.with_suffix(".log")
    with log_path.open("w") as log:
        proc = subprocess.Popen(
            [binary, "-c", candidate, "-stdout", "-v"], cwd=candidate.parent,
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


def check_get(directory, url):
    args = ocsp_args("sha256")
    openssl(directory, *args, "-no_nonce", "-reqout", "request.der")
    payload = urllib.parse.quote(base64.b64encode((directory / "request.der").read_bytes()), safe="")
    with urllib.request.urlopen(url + payload, timeout=5) as response:
        if response.headers.get_content_type() != "application/ocsp-response":
            raise RuntimeError("Unexpected content type")
        (directory / "response.der").write_bytes(response.read())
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


def check_ocsp(binary, directory, source):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    ent = directory / "ent"
    vpn = directory / "vpn"
    candidate = directory / "ocspd.toml"
    local_sources = {"ent": "ent/ca.crl", "vpn": "vpn/ca.crl"}
    candidate.write_text(config_text(port, local_sources), encoding="utf-8")
    subprocess.run([binary, "--check-config", candidate], cwd=directory, check=True, timeout=5)
    candidate.write_text(config_text(port, local_sources | {"vpn": source}), encoding="utf-8")

    url = f"http://127.0.0.1:{port}/"
    with responder(binary, candidate, port) as (proc, log):
        for issuer in (ent, vpn):
            check_get(issuer, url)
            for digest in ("sha1", "sha256", "sha384", "sha512"):
                check_response(openssl(issuer, *ocsp_args(digest), "-url", url), "good")

        now = datetime.datetime.now(datetime.timezone.utc)
        last_update = (now - datetime.timedelta(days=2)).strftime("%Y%m%d%H%M%SZ")
        next_update = (now - datetime.timedelta(days=1)).strftime("%Y%m%d%H%M%SZ")
        openssl(
            vpn, "ca", "-config", "ca.cnf", "-gencrl", "-out", "expired.crl",
            "-crl_lastupdate", last_update, "-crl_nextupdate", next_update,
        )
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


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as path:
        directory = pathlib.Path(path)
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

    print("OCSP GET and POST, both issuers, revocation, expired CRL and reload verified")


if __name__ == "__main__":
    main()
