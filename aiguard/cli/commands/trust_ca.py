"""``aiguard trust-ca``: read the outbound CA certificate and say how to trust it."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import shlex
import ssl
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ...errors import AiguardError
from ..exitcodes import EXIT_OK
from ..helpers import _write_atomic
from ..run import _Run


def _os_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _decode_base64(text: str) -> Optional[bytes]:
    try:
        return base64.b64decode("".join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        return None


def _is_pkcs12(der: bytes) -> bool:
    """A PKCS#12 file is a DER sequence that starts with the version number 3 (a certificate
    starts with another sequence)."""
    if len(der) < 2 or der[0] != 0x30:
        return False
    header = 2 + (der[1] & 0x7F if der[1] & 0x80 else 0)
    return der[header:header + 3] == b"\x02\x01\x03"


def _certificate_pem(der: bytes) -> Optional[str]:
    """PEM text when ``der`` is a certificate that the TLS library can read, else None."""
    pem = ssl.DER_cert_to_PEM_cert(der)     # this only wraps the bytes, it checks nothing
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.load_verify_locations(cadata=pem)
    except (ssl.SSLError, ValueError):
        return None
    return pem if context.cert_store_stats().get("x509") else None


def _normalize_pem(data: Any, *, what: str = "certificate") -> str:
    """PEM text (one or more certificates, LF line ends) from PEM text, base64 DER or
    DER bytes. Refuses files with private keys, PKCS#12 files and anything that is not a
    certificate."""
    text = data.decode("latin-1") if isinstance(data, bytes) else str(data or "")
    if "PRIVATE KEY" in text:
        raise AiguardError(
            "This file contains a private key", code="cli.private_key",
            why="Only the CA certificate is needed to trust the gateway; a private key must "
                "never be copied to the demo computers.",
            fix=["SmartConsole > Gateway > HTTPS Inspection > Step 2: Export certificate "
                 "(certificate only, no private key)",
                 "Or let aiguard read it from the management server: aiguard trust-ca"],
            state="Nothing was written.")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "-----BEGIN" in text:
        ders = [_decode_base64(body) for body in re.findall(
            r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)]
    else:
        ders = [_decode_base64(text) or (data if isinstance(data, bytes) else None)]
    if any(_is_pkcs12(der) for der in ders if der):
        raise AiguardError(
            "The %s is a PKCS#12 file, not a certificate" % what, code="cli.pkcs12",
            why="A PKCS#12 file (.p12, .pfx) usually holds the CA's private key. Only the CA "
                "certificate is needed, and the private key must never be copied to the demo "
                "computers.",
            fix=["SmartConsole > Gateway > HTTPS Inspection > Step 2: Export certificate "
                 "(certificate only, no private key)",
                 "Or let aiguard read it from the management server: aiguard trust-ca"],
            state="Nothing was written.")
    pems = [pem for pem in (_certificate_pem(der) for der in ders if der) if pem]
    if not pems:
        raise AiguardError(
            "No certificate found in the %s" % what, code="cli.no_certificate",
            why="Expected a PEM (-----BEGIN CERTIFICATE-----) or DER certificate.",
            fix=["Export the outbound CA again: SmartConsole > Gateway > HTTPS Inspection > "
                 "Step 2: Export certificate",
                 "Or let aiguard read it from the management server: aiguard trust-ca"],
            state="Nothing was written.")
    return "".join(pems)


def _pem_sha256(pem: str) -> str:
    der = ssl.PEM_cert_to_DER_cert(pem.split("-----END CERTIFICATE-----")[0]
                                   + "-----END CERTIFICATE-----\n")
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def _trust_sections(path: Path, target: str) -> List[Tuple[str, List[str]]]:
    win = '"%s"' % path
    posix = shlex.quote(str(path))
    out: List[Tuple[str, List[str]]] = []
    if target in ("windows", "all"):
        out.append(("Windows  (PowerShell or Command Prompt, run as Administrator)", [
            "certutil -addstore -f Root %s" % win,
            "or in PowerShell: Import-Certificate -FilePath %s -CertStoreLocation "
            "Cert:\\LocalMachine\\Root" % win,
            "many computers: deploy it by GPO (Computer Configuration > Policies > Windows "
            "Settings > Security Settings > Public Key Policies > Trusted Root Certification "
            "Authorities)",
        ]))
    if target in ("macos", "all"):
        out.append(("macOS", [
            "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "
            "%s" % posix,
        ]))
    if target in ("linux", "all"):
        out.append(("Linux  (Debian / Ubuntu)", [
            "sudo cp %s /usr/local/share/ca-certificates/aiguard-outbound-ca.crt" % posix,
            "sudo update-ca-certificates",
        ]))
        out.append(("Linux  (RHEL / Fedora)", [
            "sudo cp %s /etc/pki/ca-trust/source/anchors/aiguard-outbound-ca.pem" % posix,
            "sudo update-ca-trust",
        ]))
    return out


def _env_command(target: str, var: str, value: str) -> str:
    if target == "windows":
        return '$env:%s = "%s"' % (var, value)
    return "export %s=%s" % (var, shlex.quote(value))


def cmd_trust_ca(run: _Run) -> int:
    meta: Dict[str, Any] = {}
    source = run.arg("from_file")
    if source:
        src = Path(str(source)).expanduser()
        try:
            raw = src.read_bytes()
        except OSError as exc:
            raise AiguardError("Could not read %s" % src, code="cli.read_failed",
                               server_said=str(exc), fix=["Check the path and the permissions"],
                               state="Nothing was written.")
        pem = _normalize_pem(raw, what=str(src))
        # Programs need PEM text. Without --export a PEM file is used where it is; any other
        # file is converted, as the commands below would fail with the original.
        keep = b"-----BEGIN CERTIFICATE-----" in raw and not run.arg("export")
        dest = src if keep else Path(str(run.arg("export") or
                                         (run.home / "outbound-ca.pem"))).expanduser()
        run.banner()
    else:
        s = run.open()
        run.banner()
        run.connect()
        run.stage = "read the outbound inspection certificate"
        meta = s.outbound_ca()
        value = (meta.get("pem") or meta.get("base64-public-certificate")
                 or meta.get("public_certificate"))
        if not value:
            if meta.get("pkcs12_only"):
                raise AiguardError(
                    "The management server returned the outbound CA only as PKCS#12",
                    code="cli.no_pem",
                    why="Management API 1.9.x replies with base64-certificate only; the PEM field "
                        "(base64-public-certificate) needs Management API 2 or later.",
                    fix=["SmartConsole > Gateway > HTTPS Inspection > Step 2: Export certificate",
                         "Then: aiguard trust-ca --from-file <exported file>"],
                    state="Nothing was written.")
            raise AiguardError("The management server returned no outbound CA certificate",
                               code="cli.no_pem",
                               fix=["SmartConsole > Gateway > HTTPS Inspection > Step 1: create or "
                                    "import the outbound CA, publish, then run aiguard trust-ca"],
                               state="Nothing was written.")
        pem = _normalize_pem(value, what="management server reply")
        keep = False
        dest = Path(str(run.arg("export") or (run.home / "outbound-ca.pem"))).expanduser()
    if not keep:
        if dest.exists() and not run.arg("force"):
            try:
                same = _normalize_pem(dest.read_bytes()) == pem
            except AiguardError:
                same = False
            if not same:
                raise AiguardError(
                    "%s already exists" % dest, code="cli.file_exists",
                    fix=["Pass --force to overwrite it", "Or choose another file: --export FILE"],
                    state="Nothing was written.")
        _write_atomic(dest, pem)
        if run.log is not None:
            run.log.info("cli", "outbound CA written", path=str(dest), sha256=_pem_sha256(pem))
    dest = dest.resolve()
    target = run.arg("target_os") or "auto"
    if target == "auto":
        target = _os_name()
    dot = " %s " % run.c.g("dot")
    run.p()
    run.p("  %s" % run.bold("Trust the gateway's outbound CA on the demo computers"))
    facts = [x for x in (meta.get("name"), ("issued by %s" % meta["issued-by"]) if meta.get("issued-by")
                         else None, ("valid to %s" % meta["valid-to"]) if meta.get("valid-to") else None)
             if x]
    if facts:
        run.line("info", "Certificate", dot.join(str(f) for f in facts))
    run.line("info", "SHA-256", _pem_sha256(pem))
    run.line("ok", "File" if keep else "Saved", str(dest))
    run.p()
    run.p("  aiguard never changes the trust store. Run these yourself:")
    for title, cmds in _trust_sections(dest, target):
        run.p()
        run.p("  %s" % run.bold(title))
        for cmd in cmds:
            run.p("    %s" % cmd)
    env_os = "windows" if target == "windows" else "posix"
    run.p()
    run.p("  %s" % run.bold("Apps with their own CA list"))
    rows = [("Python requests", _env_command(env_os, "REQUESTS_CA_BUNDLE", "<bundle.pem>")),
            ("httpx, OpenAI and Anthropic SDKs", _env_command(env_os, "SSL_CERT_FILE", "<bundle.pem>")),
            ("Node.js", _env_command(env_os, "NODE_EXTRA_CA_CERTS", str(dest)))]
    for label, cmd in rows:
        run.p("    %s %s" % (label.ljust(34), cmd))
    run.note("REQUESTS_CA_BUNDLE and SSL_CERT_FILE replace the default CA list: point them at a "
             "file with the public CAs plus this one (for example the OS bundle after the step "
             "above: /etc/ssl/certs/ca-certificates.crt on Debian/Ubuntu). NODE_EXTRA_CA_CERTS adds "
             "to Node's built-in list.")
    if target != "all":
        run.note("Commands for the other systems: aiguard trust-ca --os all", indent=4)
    run.p()
    run.p("  This kit only:  aiguard demo --outbound-ca %s" % (
        '"%s"' % dest if target == "windows" else shlex.quote(str(dest))))
    return EXIT_OK
