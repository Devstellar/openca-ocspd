"""Exercise the standalone OCSP daemon with a software key and a downloaded CRL."""

import base64
import functools
import grp
import http.server
import json
import os
import pathlib
import pwd
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request


def openssl(directory, *args):
    run = subprocess.run(
        ["openssl", *args], cwd=directory, capture_output=True, text=True, timeout=15
    )
    if run.returncode:
        raise RuntimeError(run.stdout + run.stderr)
    return run.stdout + run.stderr


def make_pki(directory):
    openssl(
        directory,
        "req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc",
        "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=OCSPD integration CA",
        "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
    )
    openssl(
        directory, "req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj",
        "/CN=OCSPD integration leaf", "-keyout", "leaf.key", "-out", "leaf.csr",
    )
    openssl(
        directory, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem",
        "-CAkey", "ca.key", "-set_serial", "1", "-days", "1", "-out", "leaf.pem",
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


def check_ocsp(binary, directory, source):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    user = json.dumps(pwd.getpwuid(os.getuid()).pw_name)
    group = json.dumps(grp.getgrgid(os.getgid()).gr_name)
    config = (
        f'[server]\nlisten="127.0.0.1:{port}"\nuser={user}\ngroup={group}\n'
        'pid_file="ocspd.pid"\n[response]\nsignature_digest="SHA256"\n'
        '[signers.ca]\ncertificate="ca.pem"\nprivate_key="ca.key"\n'
        '[issuers.ca]\ncertificate="ca.pem"\nsigner="ca"\n'
    )
    candidate = directory / "ocspd.toml"
    candidate.write_text(config + 'crl="ca.crl"\n', encoding="utf-8")
    subprocess.run([binary, "--check-config", candidate], cwd=directory, check=True, timeout=5)
    candidate.write_text(config + f"crl={json.dumps(source)}\n", encoding="utf-8")

    log_path = directory / "ocspd.log"
    url = f"http://127.0.0.1:{port}/"
    with log_path.open("w") as log:
        proc = subprocess.Popen(
            [binary, "-c", candidate, "-stdout", "-v"], cwd=directory,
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

            args = ["ocsp", "-sha512", "-issuer", "ca.pem", "-cert", "leaf.pem", "-CAfile", "ca.pem"]
            post = openssl(directory, *args, "-url", url)
            if "Response verify OK" not in post or "leaf.pem: good" not in post:
                raise RuntimeError(post)

            openssl(directory, *args, "-no_nonce", "-reqout", "request.der")
            payload = urllib.parse.quote(base64.b64encode((directory / "request.der").read_bytes()), safe="")
            with urllib.request.urlopen(url + payload, timeout=5) as response:
                if response.headers.get_content_type() != "application/ocsp-response":
                    raise RuntimeError("Unexpected content type")
                (directory / "response.der").write_bytes(response.read())
            get = openssl(directory, *args, "-no_nonce", "-respin", "response.der")
            if "Response verify OK" not in get or "leaf.pem: good" not in get:
                raise RuntimeError(get)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as path:
        directory = pathlib.Path(path)
        make_pki(directory)
        handler = functools.partial(QuietHandler, directory=directory)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                check_ocsp(binary, directory, f"http://127.0.0.1:{server.server_port}/ca.crl")
            finally:
                server.shutdown()
                thread.join()
    print("OCSP GET and POST verified with a CRL downloaded over HTTP")


if __name__ == "__main__":
    main()
