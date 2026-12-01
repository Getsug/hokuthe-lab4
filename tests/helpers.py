"""Shared test helpers: a local test CA that can sign arbitrary certificates."""
import base64
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import elgamal_client as ec

BASE = Path(ec.__file__).resolve().parent
_CA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_ca(p=ec.EXPECTED_P, alpha=ec.EXPECTED_ALPHA):
    return ec.CaInfo(p, alpha, _CA_KEY.public_key())


def make_cert(username, pubkey, p=ec.EXPECTED_P, alpha=ec.EXPECTED_ALPHA, sign=True,
              lines_override=None):
    lines = [f"prime number basis = {p}".encode(), f"primitive element = {alpha}".encode(),
             f"username = {username}".encode(), f"user public key = {pubkey}".encode(),
             b"-" * 40]
    signed = b"".join(l + b"\r\n" for l in lines)
    sig = _CA_KEY.sign(signed, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                       hashes.SHA256()) if sign else b"\x00" * 256
    lines.append(base64.b64encode(sig))
    if lines_override:
        lines = lines_override(lines)
    return b"".join(l + b"\r\n" for l in lines)


def real_ca():
    return ec.load_ca_info(BASE / ec.CA_FILENAME)


def make_session(tmp, ca=None):
    """A Session rooted in a temp dir, using the test CA (or the one given)."""
    s = ec.Session(tmp)
    s.out_dir.mkdir(parents=True, exist_ok=True)
    s.recv_dir.mkdir(parents=True, exist_ok=True)
    s.report = ec.run_self_tests(real_ca())      # the spec test certificate needs the real CA
    s.ca = ca or test_ca()                       # tests then sign their own certificates
    return s
