"""scripts/lab_install.sh: whom it trusts with the Management API key, and what it says at the end.

The script changes a whole computer, so it never runs here. Its functions are taken out of
the file and called with the real openssl, and with stand-ins for the network and the terminal.
"""

from __future__ import annotations

import datetime
import ipaddress
import re
from pathlib import Path

import pytest

x509 = pytest.importorskip("cryptography.x509")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

INSTALLER = (Path(__file__).resolve().parents[2] / "scripts" / "lab_install.sh").read_text(encoding="utf-8")
SERVER = "192.0.2.10"

PREPARE = r"""
set -Eeuo pipefail
source ./functions.sh
DIR="$PWD" LOG=install.log WORK=work SUDO="" URL=http://192.0.2.20:9000 ORIG_ARGS=(--mgmt 192.0.2.10)
MGMT=192.0.2.10 MGMT_PORT=443 MGMT_NAME="" MGMT_FP_OPT="$(hex_of "${FINGERPRINT:-}")"
MGMT_CA=instance/aiguard/mgmt-ca.pem MGMT_TRUSTED=0 MGMT_CERT_PROBLEM=1 MGMT_API=""
mkdir -p "$WORK" instance/aiguard
timeout() { cat chain.pem; }  # only "openssl s_client" runs with a time limit here
has_tty() { [ -n "${ANSWER:-}" ]; }
ask_tty() { echo "ASKED: $1"; REPLY="$ANSWER"; }
"""


def functions():
    """Every function of the script, the long and the one-line ones."""
    found = re.findall(r"^[a-z]\w*\(\) +\{(?:.*\}(?: *#.*)?$|[^\n]*\n(?:.*\n)*?\}$)", INSTALLER, re.M)
    names = {text.split("(")[0] for text in found}
    assert {"mgmt_probe", "mgmt_trust", "mgmt_record", "set_env", "get_env", "hex_of", "die", "setup_ended"} <= names
    return "\n".join(found) + "\n"


class Certificate:
    """A certificate for SERVER, or a CA; signed by itself or by another one."""

    def __init__(self, name, signer=None, is_ca=False):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        signer = signer or self
        start = datetime.datetime(2020, 1, 1)
        builder = (
            x509.CertificateBuilder().subject_name(self.name).issuer_name(signer.name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=20000))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        )
        if not is_ca:
            address = x509.IPAddress(ipaddress.ip_address(SERVER))
            builder = builder.add_extension(x509.SubjectAlternativeName([address]), critical=False)
        self.certificate = builder.sign(signer.key, hashes.SHA256())
        self.pem = self.certificate.public_bytes(serialization.Encoding.PEM).decode()

    def fingerprint(self, algorithm):
        return ":".join("%02X" % byte for byte in self.certificate.fingerprint(algorithm))


@pytest.fixture(scope="module")
def pki():
    first, second = Certificate("First CA", is_ca=True), Certificate("Second CA", is_ca=True)
    return {"first": first, "second": second, "server": Certificate("server", first),
            "renewed": Certificate("server", first), "stranger": Certificate("server", second),
            "alone": Certificate("server")}


class Installer:
    def __init__(self, shell, folder):
        self.shell, self.folder = shell, folder
        self.saved = folder / "instance" / "aiguard" / "mgmt-ca.pem"
        (folder / "functions.sh").write_text(functions(), encoding="utf-8", newline="\n")
        (folder / ".env").write_text("A=1\n", newline="\n")
        shell.program("curl", 'echo "curl $*" >> "$CALLS"\nprintf "\\n401"\n')

    def trust_before(self, certificate):
        """The state after an earlier run."""
        self.saved.parent.mkdir(parents=True)
        self.saved.write_text(certificate.pem, newline="\n")

    def call(self, code, **env):
        return self.shell.run("bash", "-c", PREPARE + code, cwd=self.folder, **env)

    def probe(self, *chain, **env):
        """Check a server that presents this chain, and write the result to .env."""
        (self.folder / "chain.pem").write_text("".join(c.pem for c in chain), newline="\n")
        return self.call('mgmt_probe; mgmt_record; echo "problem=$MGMT_CERT_PROBLEM api=$MGMT_API"', **env)

    def settings(self):
        return dict(line.split("=", 1) for line in (self.folder / ".env").read_text().splitlines())


@pytest.fixture
def installer(shell, tmp_path):
    folder = tmp_path / "kit"
    folder.mkdir()
    return Installer(shell, folder)


def holds(path, certificate):
    return path.read_text().split() == certificate.pem.split()


def test_a_new_server_is_trusted_only_after_a_yes(installer, pki):
    result = installer.probe(pki["server"], pki["first"], ANSWER="yes")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.index(pki["server"].fingerprint(hashes.SHA1())) < result.stdout.index("ASKED")
    assert "api fingerprint" in result.stdout
    assert holds(installer.saved, pki["first"])
    assert "problem=0 api=401" in result.stdout
    assert installer.settings()["AIGUARD_MGMT_FINGERPRINT_SHA1"] == pki["server"].fingerprint(hashes.SHA1())


@pytest.mark.parametrize("answer", ["no", "y"])
def test_any_other_answer_stops_before_the_server_is_called(installer, pki, answer):
    result = installer.probe(pki["server"], pki["first"], ANSWER=answer)
    assert result.returncode == 1
    assert "was not confirmed" in result.stdout
    assert not installer.saved.exists()
    assert installer.shell.recorded() == []


def test_without_a_terminal_a_new_server_is_not_trusted(installer, pki):
    result = installer.probe(pki["server"], pki["first"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert "--mgmt-fingerprint" in result.stdout and "problem=1" in result.stdout
    assert not installer.saved.exists()
    assert installer.shell.recorded() == []
    assert set(installer.settings()) == {"A", "AIGUARD_MGMT_SERVER", "AIGUARD_MGMT_PORT"}


@pytest.mark.parametrize("algorithm", [hashes.SHA1(), hashes.SHA256()])
def test_the_right_fingerprint_replaces_the_question(installer, pki, algorithm):
    result = installer.probe(pki["server"], pki["first"], FINGERPRINT=pki["server"].fingerprint(algorithm).lower())
    assert "problem=0 api=401" in result.stdout, result.stdout + result.stderr
    assert holds(installer.saved, pki["first"])


@pytest.mark.parametrize("known", [False, True])
def test_a_wrong_fingerprint_stops_also_for_a_known_server(installer, pki, known):
    if known:
        installer.trust_before(pki["first"])
    result = installer.probe(pki["server"], pki["first"], ANSWER="yes",
                             FINGERPRINT=pki["stranger"].fingerprint(hashes.SHA1()))
    assert result.returncode == 1
    assert "does not show the certificate" in result.stdout
    assert installer.saved.exists() is known
    assert installer.shell.recorded() == []


@pytest.mark.parametrize("chain", [("server", "first"), ("renewed", "first"), ("renewed",)])
def test_a_server_that_the_saved_ca_verifies_is_not_asked_about(installer, pki, chain):
    installer.trust_before(pki["first"])
    result = installer.probe(*(pki[name] for name in chain))
    assert "problem=0 api=401" in result.stdout, result.stdout + result.stderr
    assert "ASKED" not in result.stdout
    assert holds(installer.saved, pki["first"])


def test_a_self_signed_server_is_known_the_second_time(installer, pki):
    installer.trust_before(pki["alone"])
    result = installer.probe(pki["alone"])
    assert "problem=0 api=401" in result.stdout, result.stdout + result.stderr
    assert holds(installer.saved, pki["alone"])


@pytest.mark.parametrize("env, stops", [({}, True), ({"ANSWER": "no"}, True), ({"ANSWER": "yes"}, False)])
def test_another_ca_does_not_replace_the_saved_one_in_silence(installer, pki, env, stops):
    before = pki["server"].fingerprint(hashes.SHA1())
    installer.trust_before(pki["first"])
    with open(installer.folder / ".env", "a", newline="\n") as env_file:
        env_file.write("AIGUARD_MGMT_FINGERPRINT_SHA1=%s\n" % before)
    result = installer.probe(pki["stranger"], pki["second"], **env)
    for certificate in ("server", "stranger", "first"):
        assert pki[certificate].fingerprint(hashes.SHA1()) in result.stdout
    assert result.returncode == (1 if stops else 0), result.stdout + result.stderr
    assert holds(installer.saved, pki["first" if stops else "second"])
    if stops:
        assert installer.shell.recorded() == []
        assert installer.settings()["AIGUARD_MGMT_FINGERPRINT_SHA1"] == before
    else:
        assert holds(installer.saved.with_name("mgmt-ca.pem.old"), pki["first"])


@pytest.mark.parametrize("value", ["12:34", "Z" * 40, "A" * 41])
def test_a_fingerprint_that_is_none_is_refused_at_once(shell, value):
    result = shell.run("bash", "scripts/lab_install.sh", "--mgmt", SERVER, "--mgmt-fingerprint", value)
    assert result.returncode == 2
    assert "--mgmt-fingerprint must be" in result.stderr


def test_the_end_of_the_setup_tells_an_open_proof_from_a_stop(installer):
    from aiguard.cli.exitcodes import EXIT_ERROR, EXIT_MISMATCH

    unproven = installer.call("setup_ended %d" % EXIT_MISMATCH).stdout
    assert "did not prove" in unproven and "Setup stopped" not in unproven
    assert "aiguard demo --scene injection" in unproven and "aiguard rollback ID" in unproven
    stopped = installer.call("setup_ended %d" % EXIT_ERROR).stdout
    assert "Setup stopped (exit code %d)" % EXIT_ERROR in stopped and "rollback" not in stopped


def test_the_messages_name_no_machine_of_one_lab():
    assert re.findall(r"win_client|MobaXterm|server-22", INSTALLER) == []
