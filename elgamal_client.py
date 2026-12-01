#!/usr/bin/env python3
"""El Gamal / AES-GCM / HMAC client for the course crypto server.

Implements requirements_v2.md and design_v1.md. The protocol authority is
crypto_message_spec_v3.md.

The file is organised in layers; a layer only calls layers above it:

    1. constants and errors        6. storage (safe writes)
    2. input validation            7. self-tests
    3. crypto primitives           8. services (no Tk)
    4. certificates                9. GUI (Tk, imported lazily)
    5. protocol

Everything up to the services layer is pure Python and is unit-tested
without a display. Secrets (AES/HMAC keys, the private exponent a, the
ephemeral exponent b, shared secrets) are never printed or logged.
"""
from __future__ import annotations

import base64
import binascii
import enum
import hashlib
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import socket
import struct
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ===========================================================================
# 1. Constants and errors
# ===========================================================================

BASE_DIR = Path(__file__).resolve().parent
CA_FILENAME = "Pre_installed_CA_information.txt"

MAX_HEADER = 1000
MAX_PAYLOAD = 1_048_576                 # 1 MiB (spec section 8)
MAX_PLAINTEXT = MAX_PAYLOAD - 28        # nonce(12) + tag(16) overhead
MAX_CERT_REPLY = 4096                   # defensive application limit, not a spec limit
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 30
DEFAULT_PORT = 8080

EXPECTED_P = 4294967291
EXPECTED_ALPHA = 1000005
NO_CERT_DETAIL = "no certificate for that user"


class ClientError(Exception):
    """Base class for every error this client raises on purpose."""


class ValidationError(ClientError):
    """Client-side input problem; no connection was opened."""


class NetworkError(ClientError):
    """Connect failure, timeout, reset or truncated reply."""


class ProtocolError(ClientError):
    """Malformed or unexpected server reply."""


class ServerError(ClientError):
    """The server replied with type == "error"."""

    def __init__(self, detail: str):
        self.detail = detail[:200]
        super().__init__(f"server error: {self.detail}")


class NoCertificateError(ServerError):
    """The server has no certificate for the requested user (not a fault)."""

    def __init__(self):
        super().__init__(NO_CERT_DETAIL)


class CertificateRejected(ClientError):
    """A certificate failed verification. This is an outcome, not a program fault."""

    def __init__(self, failed_check: str, message: str):
        self.failed_check = failed_check
        super().__init__(f"certificate rejected ({failed_check}): {message}")


class CaInfoError(ClientError):
    """Pre_installed_CA_information.txt is missing or unparsable."""


class FileError(ClientError):
    """File I/O problem."""


class PartialWriteError(FileError):
    """A multi-file write failed and rollback could not fully complete."""

    def __init__(self, message: str, backup_paths: list[Path], new_state_paths: list[Path]):
        self.backup_paths = list(backup_paths)
        self.new_state_paths = list(new_state_paths)
        super().__init__(message)


class SelfTestError(ClientError):
    """A startup self-test failed, so the operation is disabled."""


class HmacOutcome(enum.Enum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    ERROR = "ERROR"


# ===========================================================================
# 2. Input validation
# ===========================================================================

_USERNAME_RE = re.compile(r"[A-Za-z0-9_.\-]{1,32}")
_CERT_USERNAME_RE = re.compile(r"[A-Za-z0-9_\-]{1,32}")
_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?")


def validate_username(value: str) -> str:
    if not isinstance(value, str) or not _USERNAME_RE.fullmatch(value):
        raise ValidationError(
            "Username must be 1-32 characters from A-Z a-z 0-9 _ . - (no spaces).")
    return value


def validate_cert_username(value: str, what: str = "Recipient Andrew ID") -> str:
    if not isinstance(value, str) or not _CERT_USERNAME_RE.fullmatch(value):
        raise ValidationError(
            f"{what} must be 1-32 characters from A-Z a-z 0-9 _ - (dots are not allowed).")
    return value


def validate_host(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValidationError("Server address must be a non-empty host name or IP address.")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if len(value) > 253 or not all(_HOST_LABEL_RE.fullmatch(l) for l in value.split(".")):
        raise ValidationError("Server address is not a valid host name, IPv4 or IPv6 address.")
    return value


def validate_port(value) -> int:
    text = str(value).strip()
    if not text.isascii() or not text.isdigit():
        raise ValidationError("Port must be a whole number from 1 to 65535.")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValidationError("Port must be a whole number from 1 to 65535.")
    return port


def check_size(path: Path, limit: int, what: str) -> int:
    path = Path(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise FileError(f"Cannot read '{path.name}': {exc.strerror or exc}") from exc
    if not path.is_file():
        raise ValidationError(f"'{path.name}' is not a file.")
    if size > limit:
        raise ValidationError(
            f"'{path.name}' is {size:,} bytes, which exceeds the {what} limit of {limit:,} bytes.")
    return size


@dataclass(frozen=True)
class Conn:
    host: str
    port: int
    username: str

    @classmethod
    def from_fields(cls, host: str, port, username: str) -> "Conn":
        """Validate GUI field values; nothing is opened or stored."""
        return cls(validate_host(host), validate_port(port), validate_username(username))


# ===========================================================================
# 3. Crypto primitives
# ===========================================================================

_B64_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def b64_decode_strict(data: bytes | str, what: str = "value") -> bytes:
    """Standard Base64 only, canonical, '=' padded; anything else is rejected."""
    raw = data.encode("ascii") if isinstance(data, str) else bytes(data)
    try:
        out = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationError(f"{what} is not valid standard Base64.") from exc
    if base64.b64encode(out) != raw:
        raise ValidationError(f"{what} is not canonical standard Base64.")
    return out


def custom_hmac(key: bytes, data: bytes) -> bytes:
    """Course-specific HMAC (spec section 6). NOT RFC 2104.

    HMAC = SHA-256(Ko || SHA-256(Ki || data)), Ki = K xor 0x36.., Ko = K xor 0x5c..,
    both 32 bytes, no block padding. Raw 32-byte digests, never hex.
    """
    if len(key) != 32:
        raise ValueError("HMAC key must be 32 bytes")
    ki = bytes(k ^ 0x36 for k in key)
    ko = bytes(k ^ 0x5C for k in key)
    inner = hashlib.sha256(ki + data).digest()
    return hashlib.sha256(ko + inner).digest()


def aes_gcm_encrypt(key: bytes, plaintext: bytes, nonce: Optional[bytes] = None) -> bytes:
    """Return nonce(12) || ciphertext || tag(16), no associated data.

    `nonce` is injectable only so the spec test vector can be checked; real
    calls always get a fresh os.urandom(12).
    """
    if nonce is None:
        nonce = os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def elgamal_encrypt_key(b64_key: bytes, p: int, alpha: int, beta: int) -> list[bytes]:
    """El Gamal-encrypt a 44-character Base64 AES key in 11 groups of 4 characters.

    Returns 11 lines of 12 Base64 characters (sigma || y2, 4-byte big-endian each),
    without line terminators. A fresh b is drawn per group and never stored.
    """
    if len(b64_key) != 44 or not set(b64_key) <= _B64_CHARS:
        raise ValueError("expected a 44-character Base64 key")
    if not 1 < p < 2 ** 32:
        raise ValueError("p must fit in 32 bits")
    if not 1 <= beta <= p - 1:
        raise ValueError("public key out of range")
    lines = []
    for i in range(0, 44, 4):
        x = int.from_bytes(b64_key[i:i + 4], "big")
        if not 0 <= x < p:
            raise ValueError("plaintext group is not smaller than p")
        b = secrets.randbelow(p - 1) + 1          # fresh, cryptographically secure, per group
        sigma = pow(alpha, b, p)
        delta = pow(beta, b, p)
        y2 = (delta * x) % p
        lines.append(base64.b64encode(sigma.to_bytes(4, "big") + y2.to_bytes(4, "big")))
    return lines


_CT_LINE_RE = re.compile(rb"[A-Za-z0-9+/]{11}=")


def parse_ciphertext_file(raw: bytes, p: int) -> list[tuple[int, int]]:
    """Strictly parse and validate an 11-line El Gamal ciphertext file (D5)."""
    if len(raw) > 4096:
        raise ValidationError("Ciphertext file is far larger than an 11-line El Gamal file.")
    body = raw[:-2] if raw.endswith(b"\r\n") else raw   # a missing final CRLF is tolerated
    lines = body.split(b"\r\n")
    if len(lines) != 11:
        raise ValidationError(
            f"Ciphertext file must have exactly 11 CRLF-terminated lines (found {len(lines)}).")
    pairs = []
    for n, line in enumerate(lines, 1):
        if not _CT_LINE_RE.fullmatch(line):
            raise ValidationError(f"Line {n} is not 12 Base64 characters.")
        try:
            blob = b64_decode_strict(line, f"Line {n}")
        except ValidationError:
            raise ValidationError(f"Line {n} is not canonical Base64.") from None
        if len(blob) != 8:
            raise ValidationError(f"Line {n} does not decode to 8 bytes.")
        sigma = int.from_bytes(blob[:4], "big")
        y2 = int.from_bytes(blob[4:], "big")
        if not 1 <= sigma < p:
            raise ValidationError(f"Line {n}: sigma is out of range.")
        if not 0 <= y2 < p:
            raise ValidationError(f"Line {n}: y2 is out of range.")
        pairs.append((sigma, y2))
    return pairs


def elgamal_decrypt_pairs(pairs: list[tuple[int, int]], p: int, a: int) -> bytes:
    """Recover the 44-character Base64 AES key (D6, D7)."""
    out = bytearray()
    for sigma, y2 in pairs:
        delta = pow(sigma, a, p)
        x = (pow(delta, -1, p) * y2) % p
        out += x.to_bytes(4, "big")
    text = bytes(out)
    if len(text) != 44 or not set(text) <= _B64_CHARS:
        raise ValidationError(
            "Decryption did not produce a valid AES key. The private exponent may be wrong "
            "or the file may be corrupted.")
    try:
        key = b64_decode_strict(text, "Recovered key")
    except ValidationError:
        raise ValidationError(
            "Decryption did not produce a valid AES key. The private exponent may be wrong "
            "or the file may be corrupted.") from None
    if len(key) != 32:
        raise ValidationError("Recovered key is not 32 bytes. The private exponent may be wrong.")
    return text


# ===========================================================================
# 4. Certificates
# ===========================================================================

@dataclass(frozen=True)
class CaInfo:
    p: int
    alpha: int
    public_key: rsa.RSAPublicKey


def load_ca_info(path: Path) -> CaInfo:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CaInfoError(f"Cannot read {path.name}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise CaInfoError(f"{path.name} is not valid UTF-8 text.") from exc
    m_p = re.search(r"^\s*p\s*=\s*(\d+)\s*$", text, re.MULTILINE)
    m_a = re.search(r"^\s*alpha\s*=\s*(\d+)\s*$", text, re.MULTILINE)
    m_k = re.search(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", text, re.DOTALL)
    if not (m_p and m_a and m_k):
        raise CaInfoError(f"{path.name} must contain p, alpha and a PEM public key.")
    try:
        key = serialization.load_pem_public_key(m_k.group(0).encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise CaInfoError(f"The CA public key in {path.name} could not be loaded.") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048:
        raise CaInfoError("The CA public key must be a 2048-bit RSA key.")
    return CaInfo(int(m_p.group(1)), int(m_a.group(1)), key)


@dataclass(frozen=True)
class Certificate:
    """A certificate that passed verify_certificate(). Only these may supply a public key."""
    p: int
    alpha: int
    username: str
    pubkey: int
    raw: bytes


@dataclass(frozen=True)
class _ParsedCertificate:
    p: int
    alpha: int
    username: str
    pubkey: int
    signed: bytes
    signature: bytes
    raw: bytes


_CERT_LABELS = (b"prime number basis = ", b"primitive element = ",
                b"username = ", b"user public key = ")
_DECIMAL_RE = re.compile(rb"(?:0|[1-9][0-9]*)")
_CERT_NAME_RE = re.compile(rb"[A-Za-z0-9_\-]{1,32}")


def parse_certificate(raw: bytes) -> _ParsedCertificate:
    """Strict six-line CRLF format of spec section 13.1 (check 1)."""
    def bad(msg: str):
        return CertificateRejected("format", msg)

    if len(raw) > MAX_CERT_REPLY:
        raise bad("file is too large")
    if not raw.isascii():
        raise bad("contains non-ASCII bytes")
    if not raw.endswith(b"\r\n"):
        raise bad("the last line is not terminated by CRLF")
    parts = raw.split(b"\r\n")
    if len(parts) != 7 or parts[6] != b"":
        raise bad("must be exactly six CRLF-terminated lines")
    lines = parts[:6]
    if any(b"\n" in l or b"\r" in l for l in lines):
        raise bad("contains a bare CR or LF")
    values = []
    for n, label in enumerate(_CERT_LABELS):
        if not lines[n].startswith(label):
            raise bad(f"line {n + 1} must start with '{label.decode().rstrip()}'")
        values.append(lines[n][len(label):])
    if not _DECIMAL_RE.fullmatch(values[0]) or not _DECIMAL_RE.fullmatch(values[1]):
        raise bad("p and alpha must be plain decimal integers")
    if not _CERT_NAME_RE.fullmatch(values[2]):
        raise bad("username must be 1-32 characters from A-Z a-z 0-9 _ -")
    if not _DECIMAL_RE.fullmatch(values[3]):
        raise bad("public key must be a plain decimal integer")
    if lines[4] != b"-" * 40:
        raise bad("line 5 must be exactly 40 hyphens")
    try:
        signature = b64_decode_strict(lines[5], "signature")
    except ValidationError:
        raise bad("signature is not valid standard Base64") from None
    if len(signature) != 256:
        raise bad("signature must decode to 256 bytes")
    signed = b"".join(l + b"\r\n" for l in lines[:5])
    return _ParsedCertificate(int(values[0]), int(values[1]), values[2].decode("ascii"),
                              int(values[3]), signed, signature, bytes(raw))


def verify_certificate(raw: bytes, expected_username: str, ca: CaInfo) -> Certificate:
    """Run the five checks of spec 13.3 / requirement K4, in order."""
    parsed = parse_certificate(raw)                                   # 1. format
    try:                                                              # 2. signature
        ca.public_key.verify(
            parsed.signature, parsed.signed,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256())
    except InvalidSignature:
        raise CertificateRejected("signature", "the CA signature does not verify") from None
    if parsed.username != expected_username:                          # 3. username
        raise CertificateRejected(
            "username", f"certificate is for '{parsed.username}', not '{expected_username}'")
    if (parsed.p, parsed.alpha) != (ca.p, ca.alpha) or \
            (parsed.p, parsed.alpha) != (EXPECTED_P, EXPECTED_ALPHA):  # 4. parameters
        raise CertificateRejected("parameters", "p and alpha do not match the pre-installed CA data")
    if not 1 <= parsed.pubkey <= parsed.p - 1:                        # 5. key range
        raise CertificateRejected("public key", "public key is not an integer from 1 to p-1")
    return Certificate(parsed.p, parsed.alpha, parsed.username, parsed.pubkey, parsed.raw)


def beta_is_weak(cert: Certificate) -> bool:
    return cert.pubkey == 1


# ===========================================================================
# 5. Protocol
# ===========================================================================

def build_message(header: dict, payload: bytes = b"") -> bytes:
    """4-byte big-endian header_len + compact UTF-8 JSON header + payload."""
    full = dict(header, payload_len=len(payload))
    hb = json.dumps(full, separators=(",", ":")).encode("utf-8")
    if len(hb) > MAX_HEADER:
        raise ValidationError(f"Request header is {len(hb)} bytes; the limit is {MAX_HEADER}.")
    return struct.pack(">I", len(hb)) + hb + payload


def recv_exact(sock, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(min(remaining, 65536))
        if not chunk:
            raise NetworkError("The connection closed before the full reply was received.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_reply(sock, caps: dict[str, int]) -> tuple[dict, bytes]:
    """Read one reply. `caps` maps each acceptable reply type to its max payload size."""
    caps = dict(caps, error=0)
    (hlen,) = struct.unpack(">I", recv_exact(sock, 4))
    if hlen == 0 or hlen > MAX_HEADER:
        raise ProtocolError(f"Reply header length {hlen} is invalid.")
    hb = recv_exact(sock, hlen)
    try:
        header = json.loads(hb.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ProtocolError("Reply header is not valid UTF-8 JSON.") from None
    if not isinstance(header, dict) or not isinstance(header.get("type"), str):
        raise ProtocolError("Reply header is not a JSON object with a type.")
    rtype = header["type"]
    if rtype not in caps:
        raise ProtocolError(f"Unexpected reply type '{rtype[:40]}'.")
    plen = header.get("payload_len", 0)
    if isinstance(plen, bool) or not isinstance(plen, int) or plen < 0:
        raise ProtocolError("Reply payload_len is invalid.")
    if plen > caps[rtype]:
        raise ProtocolError(f"Reply payload ({plen:,} bytes) exceeds the allowed size.")
    return header, recv_exact(sock, plen)


def exchange(host: str, port: int, header: dict, payload: bytes, caps: dict[str, int],
             connect_timeout: float = CONNECT_TIMEOUT,
             read_timeout: float = READ_TIMEOUT) -> tuple[dict, bytes]:
    """One connection, one request, one reply."""
    msg = build_message(header, payload)
    try:
        with socket.create_connection((host, port), timeout=connect_timeout) as sock:
            sock.settimeout(read_timeout)
            sock.sendall(msg)
            return read_reply(sock, caps)
    except TimeoutError:
        raise NetworkError("The server did not respond in time.") from None
    except OSError as exc:
        raise NetworkError(f"Network error: {exc.strerror or type(exc).__name__}") from None


def _raise_if_error(reply: dict) -> None:
    if reply["type"] == "error":
        detail = reply.get("detail")
        raise ServerError(detail if isinstance(detail, str) else "unknown error")


def cmd_get_key(c: Conn) -> bytes:
    reply, _ = exchange(c.host, c.port, {"type": "get_key", "username": c.username}, b"",
                        {"key_result": 0})
    _raise_if_error(reply)
    key = reply.get("key")
    if not isinstance(key, str):
        raise ProtocolError("key_result has no key.")
    try:
        raw = b64_decode_strict(key, "Server key")
    except ValidationError as exc:
        raise ProtocolError(str(exc)) from None
    if len(raw) != 32:
        raise ProtocolError("Server key is not 32 bytes.")
    return raw


def cmd_decrypt(c: Conn, key: bytes, blob: bytes) -> bytes:
    header = {"type": "decrypt", "username": c.username, "key": base64.b64encode(key).decode()}
    reply, data = exchange(c.host, c.port, header, blob, {"decrypt_result": MAX_PAYLOAD})
    _raise_if_error(reply)
    return data


def cmd_verify_hmac(c: Conn, key: bytes, mac: bytes, data: bytes) -> HmacOutcome:
    header = {"type": "verify_hmac", "username": c.username,
              "key": base64.b64encode(key).decode(), "hmac": base64.b64encode(mac).decode()}
    reply, _ = exchange(c.host, c.port, header, data, {"verify_result": 0})
    _raise_if_error(reply)
    result = reply.get("result")
    if result == "VERIFIED":
        return HmacOutcome.VERIFIED
    if result == "FAILED":
        return HmacOutcome.FAILED
    raise ProtocolError("verify_result has an unrecognised result.")


def cmd_get_certificate(c: Conn, cert_username: str) -> bytes:
    header = {"type": "get_certificate", "username": c.username, "cert_username": cert_username}
    reply, data = exchange(c.host, c.port, header, b"", {"certificate_result": MAX_CERT_REPLY})
    if reply["type"] == "error":
        if reply.get("detail") == NO_CERT_DETAIL:
            raise NoCertificateError()
        _raise_if_error(reply)
    return data


# ===========================================================================
# 6. Storage: safe single-file and transactional multi-file writes
# ===========================================================================
#
# Guarantees (design 3.6): a single write is atomic. A multi-file write is
# transactional, not atomic: after any failure that raises, every pre-existing
# file is back to its original bytes or its original is preserved and reported.
# No failure path deletes an existing user file. A hard crash between two
# replaces can still leave a mixed state; backups are kept until the end.

_replace = os.replace     # module-level seams so tests can inject failures
_fsync = os.fsync

_STRAY_RE = re.compile(r"^\..+\.(tmp|bak)$")


def _norm(path: Path) -> str:
    return os.path.normcase(os.path.abspath(path))


def _retry_replace(src: Path, dst: Path) -> None:
    """os.replace, retrying transient Windows PermissionErrors (antivirus, indexers)."""
    last: Optional[Exception] = None
    for _ in range(3):
        try:
            _replace(src, dst)
            return
        except PermissionError as exc:
            last = exc
            time.sleep(0.05)
    assert last is not None
    raise last


def _stage(target: Path, data: bytes) -> Path:
    """Write data to a fresh, fsynced temp file next to target."""
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix="." + target.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            _fsync(fh.fileno())
    except BaseException:
        _unlink_quiet(Path(tmp))
        raise
    return Path(tmp)


def _write_new(path: Path, data: bytes) -> None:
    with open(path, "xb") as fh:
        fh.write(data)
        fh.flush()
        _fsync(fh.fileno())


def _unlink_quiet(path: Path) -> bool:
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _preflight(path: Path, approved: set[str]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FileError(f"Cannot create folder '{path.parent}': {exc.strerror or exc}") from exc
    if path.is_symlink():
        raise FileError(f"'{path.name}' is a symbolic link; refusing to write through it.")
    if path.is_dir():
        raise FileError(f"'{path.name}' is a folder.")
    if os.path.lexists(path) and _norm(path) not in approved:
        raise FileError(
            f"'{path.name}' already exists and overwrite was not confirmed; nothing was written.")


def _as_file_error(exc: BaseException, path: Optional[Path] = None) -> BaseException:
    if isinstance(exc, ClientError):
        return exc
    if isinstance(exc, OSError):
        name = f" '{path.name}'" if path else ""
        return FileError(f"Could not write{name}: {exc.strerror or exc}")
    return exc


def write_file(path: Path, data: bytes, approved_overwrite: Iterable[Path] = ()) -> None:
    """Atomically write one file; on any failure the target is left untouched."""
    path = Path(path)
    approved = {_norm(Path(p)) for p in approved_overwrite}
    _preflight(path, approved)
    tmp = None
    try:
        tmp = _stage(path, bytes(data))
        _retry_replace(tmp, path)
    except BaseException as exc:
        if tmp is not None:
            _unlink_quiet(tmp)
        raise _as_file_error(exc, path) from exc


def write_files_transactional(items: list[tuple[Path, bytes]],
                              approved_overwrite: Iterable[Path] = ()) -> list[Path]:
    """Write several related files so that a failure never destroys an existing file.

    Phases: preflight (changes nothing) -> stage temps -> copy-back-up existing
    targets (originals stay in place) -> os.replace in order -> on failure restore
    in reverse order. Returns leftover backup paths that could not be deleted
    after a fully successful write (harmless).
    """
    items = [(Path(p), bytes(d)) for p, d in items]
    approved = {_norm(Path(p)) for p in approved_overwrite}
    seen: set[str] = set()
    for path, _ in items:
        if _norm(path) in seen:
            raise FileError(f"'{path.name}' appears twice in one write.")
        seen.add(_norm(path))
    for path, _ in items:
        _preflight(path, approved)

    temps: list[Path] = []
    backups: dict[str, Path] = {}          # normalised target -> backup path

    def discard_everything() -> None:
        for t in temps:
            _unlink_quiet(t)
        for b in backups.values():
            _unlink_quiet(b)

    try:                                    # phases 1 and 2: nothing user-visible changes
        for path, data in items:
            temps.append(_stage(path, data))
        for path, _ in items:
            if os.path.lexists(path):
                bak = path.with_name(f".{path.name}.{secrets.token_hex(4)}.bak")
                backups[_norm(path)] = bak
                _write_new(bak, path.read_bytes())
    except BaseException as exc:
        discard_everything()                # originals were never touched
        raise _as_file_error(exc) from exc

    replaced: list[Path] = []
    try:                                    # phase 3: commit
        for (path, _), tmp in zip(items, temps):
            _retry_replace(tmp, path)
            replaced.append(path)
    except BaseException as exc:
        failed_restores: list[Path] = []    # targets we could not put back
        preserved: list[Path] = []
        for path in reversed(replaced):
            bak = backups.get(_norm(path))
            try:
                if bak is not None:
                    _retry_replace(bak, path)   # restores the original bytes
                    backups.pop(_norm(path))
                else:
                    os.unlink(path)             # newly created by this very call
            except BaseException:
                failed_restores.append(path)
                if bak is not None:
                    preserved.append(bak)
        replaced_keys = {_norm(p) for p in replaced}
        for t in temps:
            _unlink_quiet(t)
        for key, bak in list(backups.items()):
            if key in replaced_keys:
                continue                    # restored or deliberately preserved above
            _unlink_quiet(bak)              # target never replaced: original intact
        base = _as_file_error(exc)
        if failed_restores:
            raise PartialWriteError(
                f"{base} Automatic rollback was incomplete. "
                f"These files are in their NEW state: {', '.join(p.name for p in failed_restores)}. "
                f"Your original files are preserved at: {', '.join(str(b) for b in preserved) or 'n/a'}.",
                preserved, failed_restores) from exc
        raise FileError(f"{base} No files were changed.") from exc

    leftovers = []                          # phase 4: success, drop the backups
    for bak in backups.values():
        if not _unlink_quiet(bak):
            leftovers.append(bak)
    return leftovers


def find_stray_files(folders: Iterable[Path]) -> list[Path]:
    """Report (never delete) leftover temp/backup files from an interrupted write."""
    found = []
    for folder in folders:
        try:
            for entry in Path(folder).iterdir():
                if entry.is_file() and _STRAY_RE.match(entry.name):
                    found.append(entry)
        except OSError:
            continue
    return found


def read_b64_key_file(path: Path, what: str) -> bytes:
    """Read a Base64 text file that must decode to exactly 32 bytes."""
    path = Path(path)
    check_size(path, 4096, what)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise FileError(f"Cannot read '{path.name}': {exc.strerror or exc}") from exc
    key = b64_decode_strict(raw.strip(b" \t\r\n"), f"The {what} file")
    if len(key) != 32:
        raise ValidationError(f"The {what} file must decode to exactly 32 bytes.")
    return key


def read_file_bytes(path: Path) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise FileError(f"Cannot read '{Path(path).name}': {exc.strerror or exc}") from exc


@dataclass
class OutputPlan:
    """Planned output files, built on the UI thread so overwrites can be confirmed first."""
    paths: list[Path]

    def existing(self) -> list[Path]:
        return [p for p in self.paths if os.path.lexists(p)]


def key_path_for(enc_path: Path) -> Path:
    """report.txt.enc -> report.txt.key; anything else gets '.key' appended."""
    enc_path = Path(enc_path)
    if enc_path.name.lower().endswith(".enc"):
        return enc_path.with_name(enc_path.name[:-4] + ".key")
    return enc_path.with_name(enc_path.name + ".key")


def default_decrypted_path(out_dir: Path, enc_path: Path) -> Path:
    """Original name without .enc; '_decrypted' is added only to avoid a collision."""
    name = Path(enc_path).name
    if name.lower().endswith(".enc"):
        name = name[:-4]
    cand = Path(out_dir) / name
    if not os.path.lexists(cand):
        return cand
    stem, suffix = os.path.splitext(name)
    cand = Path(out_dir) / f"{stem}_decrypted{suffix}"
    n = 2
    while os.path.lexists(cand):
        cand = Path(out_dir) / f"{stem}_decrypted_{n}{suffix}"
        n += 1
    return cand


# ===========================================================================
# 7. Self-tests (spec section 9 and 13.5)
# ===========================================================================

_VEC_KEY = bytes(range(32))
_VEC_NONCE = bytes(range(12))

_TEST_CERT_LINES = [
    b"prime number basis = 4294967291",
    b"primitive element = 1000005",
    b"username = mperkin2",
    b"user public key = 1034503561",
    b"-" * 40,
    b"aubjeDsCo/9gC7KQR0Ifdmp82A5wVjlVJH+liYp6CvOwAVu0dVMM4keg5MTfoFsAIP4txpLTV3r2BBvh5R6Eu1w7j3hdfICZqJN60yFOyx5IWAlCksUBjEC1p0HplwaJeqPTFij22rk1+u1TfaEVCDe53IquC9uPGrkHb2feVcuc27cfcZtspGxK5r7/4TIEecgsGTvjYhkjiQBBRujUYRBeWomVrXja/cacau8tE7z5dVgGb7Qn4VodwAQsSRjm5xdNpdBDgsX39V8c88Ea7ZUCQB0R5CHeaTuOSnZab6eyzxu2DUgXF0SCNOg4AjnZrSztPc4xDxH7K0vB8NYmjQ==",
]
TEST_CERT = b"".join(l + b"\r\n" for l in _TEST_CERT_LINES)


def check_framing_vector() -> bool:
    expected = bytes.fromhex(
        "000000397b2274797065223a226765745f6b6579222c22757365726e616d65223a2273747564656e74"
        "3031222c227061796c6f61645f6c656e223a307d")
    return build_message({"type": "get_key", "username": "student01"}, b"") == expected


def check_aes_vector() -> bool:
    expected = bytes.fromhex(
        "000102030405060708090a0b2f67ba77aac5b574ff2df305301c56437e2377b98ef3961c271928")
    try:
        return aes_gcm_encrypt(_VEC_KEY, b"hello world", _VEC_NONCE) == expected
    except Exception:
        return False


def check_hmac_vectors() -> bool:
    try:
        hello = custom_hmac(_VEC_KEY, b"hello world")
        empty = custom_hmac(_VEC_KEY, b"")
    except Exception:
        return False
    return (hello.hex() == "585c65e6deb8b876ed74222c5964060e707192df8ce9b91b6198de173fbfff2e"
            and base64.b64encode(hello).decode() == "WFxl5t64uHbtdCIsWWQGDnBxkt+M6bkbYZjeFz+//y4="
            and empty.hex() == "bb7a30c41398c718904264ee91bc9ea48a36493f9e5a5577f53a1408a6ffa5b3")


def check_cert_vector(ca: CaInfo) -> bool:
    """The spec test certificate must verify, and altered copies must not."""
    try:
        verify_certificate(TEST_CERT, "mperkin2", ca)
    except ClientError:
        return False
    for idx in range(5):                                   # lines 1-4 and the divider
        lines = list(_TEST_CERT_LINES)
        mutated = bytearray(lines[idx])
        pos = len(mutated) - 1
        mutated[pos] = ord("7") if mutated[pos] != ord("7") else ord("8")
        lines[idx] = bytes(mutated)
        bad = b"".join(l + b"\r\n" for l in lines)
        try:
            verify_certificate(bad, "mperkin2", ca)
            return False
        except CertificateRejected:
            pass
        except ClientError:
            return False
    return True


@dataclass
class SelfTestReport:
    """Result of each startup test, and which capabilities it gates (C4)."""
    results: dict[str, tuple[bool, str]] = field(default_factory=dict)

    _GATES = {"network": "framing", "aes": "aes_gcm", "hmac": "hmac", "cert": "certificate"}
    _EXPLAIN = {
        "framing": "The message framing self-test failed, so all network operations are disabled.",
        "aes_gcm": "The AES-GCM self-test failed: the AES-GCM implementation is incorrect, "
                   "so AES-GCM encryption and server decryption are disabled.",
        "hmac": "The HMAC self-test failed: the HMAC implementation is incorrect, so HMAC "
                "computation and verification are disabled.",
        "certificate": "Certificate self-test or CA data failed, so certificate verification and "
                       "El Gamal operations are disabled.",
    }

    def ok(self, capability: str) -> bool:
        return self.results.get(self._GATES[capability], (False, ""))[0]

    def why_not(self, capability: str) -> str:
        name = self._GATES[capability]
        ok, detail = self.results.get(name, (False, ""))
        return "" if ok else (detail or self._EXPLAIN[name])

    def require(self, *capabilities: str) -> None:
        for cap in capabilities:
            if not self.ok(cap):
                raise SelfTestError(self.why_not(cap))


def run_self_tests(ca: Optional[CaInfo], ca_error: str = "") -> SelfTestReport:
    rep = SelfTestReport()
    rep.results["framing"] = (check_framing_vector(), SelfTestReport._EXPLAIN["framing"])
    rep.results["aes_gcm"] = (check_aes_vector(), SelfTestReport._EXPLAIN["aes_gcm"])
    rep.results["hmac"] = (check_hmac_vectors(), SelfTestReport._EXPLAIN["hmac"])
    if ca is None:
        rep.results["certificate"] = (False, ca_error or SelfTestReport._EXPLAIN["certificate"])
    else:
        rep.results["certificate"] = (check_cert_vector(ca), SelfTestReport._EXPLAIN["certificate"])
    return rep


# ===========================================================================
# 8. Services (no Tk): workflows with preconditions enforced here
# ===========================================================================

class KeyHolder:
    """In-memory single-use key slot. One instance per workflow; never shared."""

    def __init__(self):
        self._key: Optional[bytearray] = None

    def set(self, key: bytes) -> None:
        self.clear()
        self._key = bytearray(key)

    def peek(self) -> bytes:
        if self._key is None:
            raise ValidationError("No key is held. Use the Get Key button first.")
        return bytes(self._key)

    def clear(self) -> None:
        if self._key is not None:
            for i in range(len(self._key)):          # best effort only; CPython may keep copies
                self._key[i] = 0
        self._key = None

    @property
    def present(self) -> bool:
        return self._key is not None


@dataclass
class Result:
    message: str
    paths: list[Path] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)     # security warnings (shown prominently)
    notes: list[str] = field(default_factory=list)        # housekeeping notes (status area only)


@dataclass
class HmacResult:
    outcome: HmacOutcome
    message: str


class Session:
    """All in-memory workflow state. Nothing here is written to disk."""

    def __init__(self, base_dir: Path = BASE_DIR):
        self.base_dir = Path(base_dir)
        self.out_dir = self.base_dir / "Results" / "outputs"
        self.recv_dir = self.base_dir / "Results" / "received"
        self.ca_file = self.base_dir / CA_FILENAME
        self.ca: Optional[CaInfo] = None
        self.ca_error = ""
        self.report = SelfTestReport()
        self.aes_key = KeyHolder()
        self.hmac_key = KeyHolder()
        self.recipient_cert: Optional[Certificate] = None
        self.own_cert: Optional[Certificate] = None
        self.recovered_key_b64: Optional[bytes] = None
        self.recovered_owner: Optional[str] = None      # own-certificate username used to recover it

    def start(self) -> None:
        """Create result folders, load CA data, run self-tests."""
        for d in (self.out_dir, self.recv_dir):
            d.mkdir(parents=True, exist_ok=True)
        try:
            self.ca = load_ca_info(self.ca_file)
        except CaInfoError as exc:
            self.ca, self.ca_error = None, str(exc)
        self.report = run_self_tests(self.ca, self.ca_error)

    def clear_secrets(self) -> None:
        self.aes_key.clear()
        self.hmac_key.clear()
        self.recovered_key_b64 = None
        self.recovered_owner = None

    def cert_path(self, cert_username: str) -> Path:
        return self.recv_dir / f"cert_{cert_username}.txt"


# --- Workflow 1: certificate + El Gamal -----------------------------------

def load_saved_certificate(session: Session, cert_username: str) -> Optional[Certificate]:
    """Revalidate a previously saved certificate in this session (D4). None if unusable."""
    session.report.require("cert")
    assert session.ca is not None
    path = session.cert_path(validate_cert_username(cert_username))
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    try:
        return verify_certificate(raw, cert_username, session.ca)
    except ClientError:
        return None


def fetch_and_verify_certificate(session: Session, conn: Conn, cert_username: str,
                                 role: str, approved: Iterable[Path] = ()) -> Result:
    """Fetch, verify in memory, and only then save the exact bytes (design 3.6.3)."""
    session.report.require("network", "cert")
    assert session.ca is not None
    cert_username = validate_cert_username(
        cert_username, "Your username (used as your Andrew ID)" if role == "own" else "Recipient Andrew ID")
    raw = cmd_get_certificate(conn, cert_username)
    cert = verify_certificate(raw, cert_username, session.ca)      # raises CertificateRejected
    path = session.cert_path(cert_username)
    write_file(path, raw, approved)
    if role == "own":
        session.own_cert = cert
    else:
        session.recipient_cert = cert
    warnings = []
    if beta_is_weak(cert):
        warnings.append("This public key is 1, which makes El Gamal confidentiality worthless: "
                        "anything encrypted to it can be read by anyone.")
    return Result(f"Certificate for '{cert_username}' is valid. Saved to {path.name}.",
                  [path], warnings)


def elgamal_output_paths(session: Session, cert_username: str) -> tuple[Path, Path]:
    """(original key file, encrypted key file) for a recipient certificate username (E4, E7)."""
    who = validate_cert_username(cert_username, "Certificate username")
    return (session.out_dir / f"{who}_original_aes.key",
            session.out_dir / f"{who}_encrypted_aes_key.txt")


def encrypt_aes_key_for_recipient(session: Session, recipient_id: str,
                                  approved: Iterable[Path] = (),
                                  key_file: Optional[Path] = None) -> Result:
    """El Gamal-encrypt an AES key for the recipient whose certificate was verified.

    The key is freshly generated, or (key_file given) an existing Base64 key file.
    Either way the encryption (E6) is applied to the key's 44-character Base64 text.
    """
    session.report.require("cert")
    cert = session.recipient_cert
    if cert is None or cert.username != recipient_id:
        raise ValidationError("Fetch and verify the recipient's certificate first.")
    if key_file is not None:
        key = read_b64_key_file(Path(key_file), "AES key")      # validated before anything is written
        source = f"existing key from '{Path(key_file).name}'"
    else:
        key = secrets.token_bytes(32)
        source = "a newly generated key"
    b64 = base64.b64encode(key)
    lines = elgamal_encrypt_key(b64, cert.p, cert.alpha, cert.pubkey)
    data = b"".join(l + b"\r\n" for l in lines)
    original_file, encrypted_file = elgamal_output_paths(session, cert.username)
    leftovers = write_files_transactional([(original_file, b64), (encrypted_file, data)], approved)
    warnings = ["Public key is 1: this ciphertext is not confidential."] if beta_is_weak(cert) else []
    notes = [f"Leftover backup could not be removed: {p}" for p in leftovers]
    return Result(f"Encrypted {source} for '{cert.username}'. Wrote {encrypted_file.name} and "
                  f"{original_file.name}.", [original_file, encrypted_file], warnings, notes)


def load_private_exponent(path: Path, p: int) -> int:
    """Read the decimal private exponent. The value is never shown or logged."""
    path = Path(path)
    check_size(path, 4096, "private exponent file")
    text = read_file_bytes(path).strip(b" \t\r\n")
    if not re.fullmatch(rb"[0-9]{1,40}", text):
        raise ValidationError("The private exponent file must contain one decimal integer.")
    a = int(text)
    if not 1 <= a <= p - 1:
        raise ValidationError("The private exponent is not in the range 1 to p-1.")
    return a


def decrypt_elgamal_key(session: Session, ciphertext_path: Path, private_key_path: Path) -> Result:
    session.report.require("cert")
    own = session.own_cert
    if own is None:
        raise ValidationError("Fetch and verify your own certificate first.")
    check_size(ciphertext_path, 4096, "El Gamal ciphertext")
    pairs = parse_ciphertext_file(read_file_bytes(ciphertext_path), own.p)
    a = load_private_exponent(private_key_path, own.p)
    if pow(own.alpha, a, own.p) != own.pubkey:
        raise ValidationError(
            "This private exponent does not match the public key in your certificate.")
    recovered = elgamal_decrypt_pairs(pairs, own.p, a)
    session.recovered_key_b64 = recovered
    session.recovered_owner = own.username       # the verified certificate used for this decryption
    return Result("AES key recovered (44-character Base64, 32-byte key). It is masked until revealed.")


def recovered_key_path(session: Session) -> Path:
    """Results/outputs/aes_b64_<cert_username>.key, named after the verified own certificate."""
    if session.recovered_key_b64 is None or session.recovered_owner is None:
        raise ValidationError("There is no recovered key to save.")
    owner = validate_cert_username(session.recovered_owner, "Certificate username")
    return session.out_dir / f"aes_b64_{owner}.key"


def save_recovered_key(session: Session, approved: Iterable[Path] = ()) -> Result:
    path = recovered_key_path(session)
    data = session.recovered_key_b64
    assert data is not None
    # Exactly 44 characters of canonical standard Base64 that decode to 32 bytes, nothing else.
    if len(data) != 44 or len(b64_decode_strict(data, "The recovered key")) != 32:
        raise ValidationError("The recovered key is not a valid 44-character Base64 AES key; "
                              "nothing was written.")
    write_file(path, bytes(data), approved)          # no trailing newline; overwrite needs approval
    return Result(f"Recovered key written to {path.name}.", [path])


# --- Workflow 2: AES-GCM ----------------------------------------------------

def get_aes_key(session: Session, conn: Conn) -> Result:
    session.report.require("network")
    session.aes_key.set(cmd_get_key(conn))
    return Result("AES key received from the server and held in memory (single use).")


def encrypt_file(session: Session, input_path: Path, enc_path: Path,
                 approved: Iterable[Path] = (), key_file: Optional[Path] = None) -> Result:
    """Encrypt a file with AES-GCM. Key source: the held server key, or an existing key file.

    Server key: writes <name>.key and <name>.enc together, then clears the key.
    Key file:   writes only <name>.enc; the file is never modified and a held server key is untouched.
    """
    session.report.require("aes")
    input_path, enc_path = Path(input_path), Path(enc_path)
    if key_file is not None:
        key = read_b64_key_file(Path(key_file), "AES key")
    else:
        key = session.aes_key.peek()
    check_size(input_path, MAX_PLAINTEXT, "AES-GCM plaintext")
    blob = aes_gcm_encrypt(key, read_file_bytes(input_path))
    if key_file is not None:
        write_file(enc_path, blob, approved)
        return Result(f"Encrypted '{input_path.name}' ({len(blob):,} bytes) to {enc_path.name} using "
                      f"the key in '{Path(key_file).name}'. No new key file was written.", [enc_path])
    kpath = key_path_for(enc_path)
    leftovers = write_files_transactional(
        [(kpath, base64.b64encode(key)), (enc_path, blob)], approved)
    session.aes_key.clear()                       # single use, cleared only after success
    notes = [f"Leftover backup could not be removed: {p}" for p in leftovers]
    return Result(f"Encrypted '{input_path.name}' ({len(blob):,} bytes). Wrote {enc_path.name} "
                  f"and {kpath.name}. The key was cleared; request a new one for the next file.",
                  [kpath, enc_path], notes=notes)


def decrypt_file(session: Session, conn: Conn, enc_path: Path, key_path: Path,
                 out_path: Path, approved: Iterable[Path] = ()) -> Result:
    session.report.require("network", "aes")
    enc_path, key_path, out_path = Path(enc_path), Path(key_path), Path(out_path)
    size = check_size(enc_path, MAX_PAYLOAD, ".enc file")
    if size < 28:
        raise ValidationError(f"'{enc_path.name}' is too short to be an AES-GCM file (minimum 28 bytes).")
    key = read_b64_key_file(key_path, ".key")
    plaintext = cmd_decrypt(conn, key, read_file_bytes(enc_path))
    write_file(out_path, plaintext, approved)
    return Result(f"Server decrypted '{enc_path.name}' ({len(plaintext):,} bytes) to {out_path.name}.",
                  [out_path])


# --- Workflow 3: HMAC -------------------------------------------------------

def get_hmac_key(session: Session, conn: Conn) -> Result:
    session.report.require("network")
    session.hmac_key.set(cmd_get_key(conn))
    return Result("HMAC key received from the server and held in memory (single use).")


def compute_hmac_files(session: Session, input_path: Path, hmac_path: Path, hmackey_path: Path,
                       approved: Iterable[Path] = ()) -> Result:
    session.report.require("hmac")
    key = session.hmac_key.peek()
    input_path = Path(input_path)
    check_size(input_path, MAX_PAYLOAD, "HMAC input")
    mac = custom_hmac(key, read_file_bytes(input_path))
    leftovers = write_files_transactional(
        [(Path(hmackey_path), base64.b64encode(key)), (Path(hmac_path), base64.b64encode(mac))],
        approved)
    session.hmac_key.clear()
    notes = [f"Leftover backup could not be removed: {p}" for p in leftovers]
    return Result(f"HMAC computed for '{input_path.name}'. Wrote {Path(hmac_path).name} and "
                  f"{Path(hmackey_path).name}. The key was cleared.",
                  [Path(hmackey_path), Path(hmac_path)], notes=notes)


def verify_hmac_files(session: Session, conn: Conn, input_path: Path, hmac_path: Path,
                      hmackey_path: Path) -> HmacResult:
    """VERIFIED / FAILED come only from a well-formed verify_result; everything else is ERROR."""
    try:
        session.report.require("network", "hmac")
        input_path = Path(input_path)
        check_size(input_path, MAX_PAYLOAD, "HMAC verification")
        mac = read_b64_key_file(hmac_path, ".hmac")
        key = read_b64_key_file(hmackey_path, ".hmackey")
        data = read_file_bytes(input_path)
        outcome = cmd_verify_hmac(conn, key, mac, data)
    except ClientError as exc:
        return HmacResult(HmacOutcome.ERROR, str(exc))
    local = custom_hmac(key, data) == mac
    note = "" if local else " (note: a local recomputation does not match this HMAC)"
    if outcome is HmacOutcome.VERIFIED:
        return HmacResult(outcome, "The server confirms the HMAC matches the file and key." + note)
    return HmacResult(outcome, "The server reports the HMAC does NOT match the file and key. "
                               "This is a valid result, not an error." + note)


# ===========================================================================
# 9. GUI (Tkinter / ttk)
# ===========================================================================
#
# The GUI is a thin layer: it validates inputs, asks for overwrite confirmation
# on the UI thread, then runs ONE service call in a worker thread. The worker
# never touches Tk; it posts exactly one outcome to a queue that the UI thread
# polls. Which buttons are enabled is decided by compute_enabled(), a pure
# function that is unit-tested without a display.

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

MASK = "•" * 44
REVEAL_SECONDS = 30
POLL_MS = 50


@dataclass
class UiState:
    busy: bool = False
    report: SelfTestReport = field(default_factory=SelfTestReport)
    fields: dict = field(default_factory=dict)          # field name -> text
    recipient_cert_user: Optional[str] = None           # user of the verified recipient cert
    own_cert_user: Optional[str] = None                 # user of the verified own cert
    aes_key_present: bool = False
    hmac_key_present: bool = False
    recovered_present: bool = False


def _has(st: UiState, *names: str) -> bool:
    return all(st.fields.get(n, "").strip() for n in names)


def compute_enabled(st: UiState) -> dict[str, bool]:
    """Single source of truth for which controls are enabled."""
    r, idle, f = st.report, not st.busy, st.fields
    net = idle and r.ok("network") and _has(st, "host", "port", "username")
    return {
        "inputs": idle,
        "cert_fetch": net and r.ok("cert") and _has(st, "recipient"),
        "cert_encrypt": idle and r.ok("cert") and st.recipient_cert_user is not None
                        and st.recipient_cert_user == f.get("recipient", "").strip()
                        and (f.get("elg_source", "new") != "file" or _has(st, "elg_keyfile")),
        "own_fetch": net and r.ok("cert"),
        "elg_decrypt": idle and r.ok("cert") and st.own_cert_user is not None
                       and st.own_cert_user == f.get("username", "").strip()
                       and _has(st, "elg_cipher", "elg_priv"),
        "elg_reveal": st.recovered_present,
        "elg_hide": st.recovered_present,
        "elg_save": idle and st.recovered_present,
        "aes_getkey": net and f.get("aes_source", "server") != "file",
        "aes_encrypt": idle and r.ok("aes") and _has(st, "aes_in", "aes_out")
                       and (_has(st, "aes_keyfile") if f.get("aes_source", "server") == "file"
                            else st.aes_key_present),
        "aes_decrypt": net and r.ok("aes") and _has(st, "aes_dec_enc", "aes_dec_key", "aes_dec_out"),
        "hmac_getkey": net,
        "hmac_compute": idle and r.ok("hmac") and st.hmac_key_present
                        and _has(st, "hmac_in", "hmac_out", "hmac_outkey"),
        "hmac_verify": net and r.ok("hmac") and _has(st, "hmac_v_in", "hmac_v_mac", "hmac_v_key"),
    }


def compute_hints(st: UiState) -> dict[str, str]:
    """Why a workflow's main action is unavailable (empty string when nothing is missing)."""
    r, f = st.report, st.fields
    hints = {}
    problems = []
    for cap in ("network", "aes", "hmac", "cert"):
        why = r.why_not(cap)
        if why and why not in problems:
            problems.append(why)
    hints["self_test"] = "\n".join(problems)
    if not r.ok("cert"):
        hints["cert"] = hints["own"] = r.why_not("cert")
    else:
        if not (st.recipient_cert_user and st.recipient_cert_user == f.get("recipient", "").strip()):
            hints["cert"] = "Fetch and verify the recipient's certificate to enable encryption."
        elif f.get("elg_source", "new") == "file" and not _has(st, "elg_keyfile"):
            hints["cert"] = "Select the AES key file to encrypt, or choose to generate a new key."
        else:
            hints["cert"] = ""
        hints["own"] = "" if st.own_cert_user and st.own_cert_user == f.get("username", "").strip() \
            else "Fetch and verify your own certificate (your username) to enable decryption."
    if f.get("aes_source", "server") == "file":
        key_hint = "" if _has(st, "aes_keyfile") else "Select an AES key file to enable encryption."
    else:
        key_hint = "" if st.aes_key_present else "Get a new AES key to enable encryption (keys are single use)."
    hints["aes"] = r.why_not("aes") or key_hint
    hints["hmac"] = r.why_not("hmac") or ("" if st.hmac_key_present
                                          else "Get an HMAC key to enable computing (keys are single use).")
    return hints


COLORS = {"ok": "#1b7f3b", "warn": "#a15c00", "error": "#b3261e", "info": "#1f2933"}


class App:
    def __init__(self, root: tk.Tk, session: Session):
        self.root, self.s = root, session
        self.busy = False
        self.closing = False
        self.queue: "queue.Queue" = queue.Queue()
        self.reveal_timer = None
        self.v = {n: tk.StringVar() for n in (
            "host", "port", "username", "recipient", "elg_cipher", "elg_priv",
            "aes_in", "aes_out", "aes_dec_enc", "aes_dec_key", "aes_dec_out",
            "elg_source", "elg_keyfile", "aes_source", "aes_keyfile",
            "hmac_in", "hmac_out", "hmac_outkey", "hmac_v_in", "hmac_v_mac", "hmac_v_key")}
        self.v["port"].set(str(DEFAULT_PORT))
        self.v["elg_source"].set("new")          # "new" = generate, "file" = existing key file
        self.v["aes_source"].set("server")       # "server" = get_key, "file" = existing key file
        self.key_display = tk.StringVar()
        self.cert_status = tk.StringVar(value="No recipient certificate yet.")
        self.own_status = tk.StringVar(value="No own certificate yet.")
        self.aes_status = tk.StringVar(value="No AES key held.")
        self.hmac_status = tk.StringVar(value="No HMAC key held.")
        self.hmac_result = tk.StringVar(value="")
        self.hint = {k: tk.StringVar() for k in ("self_test", "cert", "own", "aes", "hmac")}
        self.buttons: dict[str, ttk.Button] = {}
        self.inputs: list = []
        self._build()
        self._refresh_pending = False
        self.poll_id = None
        for var in self.v.values():
            var.trace_add("write", lambda *_: self.schedule_refresh())
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.poll_id = self.root.after(POLL_MS, self.poll)
        self.startup_notices()
        self.refresh()

    # ---- construction ---------------------------------------------------
    def _build(self) -> None:
        root = self.root
        root.title("El Gamal / AES-GCM / HMAC Client")
        root.minsize(860, 760)
        style = ttk.Style()
        for theme in ("vista", "clam"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        style.configure("TLabelframe.Label", font=("Segoe UI", 10, "bold"))
        style.configure("Hint.TLabel", foreground="#a15c00")
        style.configure("Big.TLabel", font=("Segoe UI", 12, "bold"))
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)

        top = ttk.Frame(root, padding=(12, 10, 12, 4))
        top.grid(row=0, column=0, sticky="ew")
        top.columnconfigure(0, weight=1)
        ttk.Label(top, textvariable=self.hint["self_test"], style="Hint.TLabel",
                  wraplength=800).grid(row=0, column=0, sticky="w")
        conn = ttk.LabelFrame(top, text="Server connection", padding=8)
        conn.grid(row=1, column=0, sticky="ew")
        for i, (label, key, width) in enumerate((("Server IP / host", "host", 26), ("Port", "port", 8),
                                                 ("Your username", "username", 22))):
            ttk.Label(conn, text=label).grid(row=0, column=2 * i, sticky="w", padx=(0 if i == 0 else 14, 4))
            e = ttk.Entry(conn, textvariable=self.v[key], width=width)
            e.grid(row=0, column=2 * i + 1)
            self.inputs.append(e)

        nb = ttk.Notebook(root)
        nb.grid(row=1, column=0, sticky="nsew", padx=12, pady=6)
        self.notebook = nb
        for title, builder in (("Certificate + El Gamal", self._build_cert_tab),
                               ("AES-GCM", self._build_aes_tab), ("HMAC", self._build_hmac_tab)):
            frame = ttk.Frame(nb, padding=10)
            frame.columnconfigure(0, weight=1)
            nb.add(frame, text=title)
            builder(frame)

        bottom = ttk.Frame(root, padding=(12, 0, 12, 10))
        bottom.grid(row=2, column=0, sticky="ew")
        bottom.columnconfigure(0, weight=1)
        self.status = tk.Text(bottom, height=9, wrap="word", state="disabled", relief="solid", borderwidth=1)
        sb = ttk.Scrollbar(bottom, command=self.status.yview)
        self.status.configure(yscrollcommand=sb.set)
        self.status.grid(row=0, column=0, sticky="ew")
        sb.grid(row=0, column=1, sticky="ns")
        for tag, color in COLORS.items():
            self.status.tag_configure(tag, foreground=color)
        self.progress = ttk.Progressbar(bottom, mode="indeterminate")
        self.progress.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(6, 0))

    def _button(self, parent, key, text, command, row, column=0, **grid):
        b = ttk.Button(parent, text=text, command=command)
        b.grid(row=row, column=column, **grid)
        self.buttons[key] = b
        return b

    def _path_row(self, parent, row, label, key, browse):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=2)
        e = ttk.Entry(parent, textvariable=self.v[key])
        e.grid(row=row, column=1, sticky="ew", padx=6, pady=2)
        b = ttk.Button(parent, text="Browse…", command=browse)
        b.grid(row=row, column=2, pady=2)
        self.inputs += [e, b]

    def _build_cert_tab(self, tab) -> None:
        f1 = ttk.LabelFrame(tab, text="1. Recipient certificate", padding=8)
        f1.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        f1.columnconfigure(1, weight=1)
        ttk.Label(f1, text="Recipient Andrew ID").grid(row=0, column=0, sticky="w")
        e = ttk.Entry(f1, textvariable=self.v["recipient"])
        e.grid(row=0, column=1, sticky="ew", padx=6)
        self.inputs.append(e)
        self._button(f1, "cert_fetch", "Fetch & Verify Certificate", self.do_fetch_recipient, 0, 2)
        ttk.Label(f1, textvariable=self.cert_status).grid(row=1, column=0, columnspan=3, sticky="w", pady=(6, 0))
        f2 = ttk.LabelFrame(tab, text="2. Encrypt an AES key for the recipient", padding=8)
        f2.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        f2.columnconfigure(1, weight=1)
        for row, (text, value) in enumerate((("Generate a new random AES key", "new"),
                                             ("Use an existing AES key file (Base64)", "file"))):
            rb_ = ttk.Radiobutton(f2, text=text, value=value, variable=self.v["elg_source"])
            rb_.grid(row=row, column=0, columnspan=3, sticky="w")
            self.inputs.append(rb_)
        self._path_row(f2, 2, "AES key file", "elg_keyfile", self.browse_elg_keyfile)
        self._button(f2, "cert_encrypt", "Encrypt AES Key", self.do_encrypt_key, 3, sticky="w", pady=6)
        ttk.Label(f2, text="Writes <recipient>_original_aes.key and <recipient>_encrypted_aes_key.txt "
                           "to Results/outputs.").grid(row=3, column=1, columnspan=2, sticky="w", padx=6)
        ttk.Label(tab, textvariable=self.hint["cert"], style="Hint.TLabel").grid(row=2, column=0, sticky="w")
        f3 = ttk.LabelFrame(tab, text="Receive / Decrypt", padding=8)
        f3.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        f3.columnconfigure(1, weight=1)
        ttk.Label(f3, text="Your own certificate is fetched using your username from the connection bar.") \
            .grid(row=0, column=0, columnspan=3, sticky="w")
        self._button(f3, "own_fetch", "Fetch & Verify Own Certificate", self.do_fetch_own, 1, sticky="w", pady=4)
        ttk.Label(f3, textvariable=self.own_status).grid(row=1, column=1, columnspan=2, sticky="w", padx=10)
        self._path_row(f3, 2, "El Gamal ciphertext file", "elg_cipher", self.browse_cipher)
        self._path_row(f3, 3, "Private exponent file", "elg_priv", self.browse_private)
        self._button(f3, "elg_decrypt", "Decrypt El Gamal Key", self.do_decrypt_key, 4, sticky="w", pady=6)
        ttk.Label(f3, text="Recovered AES key (Base64)").grid(row=5, column=0, sticky="w")
        ke = ttk.Entry(f3, textvariable=self.key_display, state="readonly")
        ke.grid(row=5, column=1, sticky="ew", padx=6)
        rb = ttk.Frame(f3)
        rb.grid(row=5, column=2)
        self._button(rb, "elg_reveal", "Reveal", self.reveal, 0, 0)
        self._button(rb, "elg_hide", "Hide", self.hide, 0, 1, padx=4)
        self._button(f3, "elg_save", "Save recovered key…", self.do_save_recovered, 6, sticky="w", pady=6)
        ttk.Label(f3, text=f"The key is masked by default and re-masks after {REVEAL_SECONDS} s.") \
            .grid(row=6, column=1, sticky="w", padx=6)
        ttk.Label(f3, textvariable=self.hint["own"], style="Hint.TLabel").grid(row=7, column=0, columnspan=3, sticky="w")

    def _build_aes_tab(self, tab) -> None:
        f1 = ttk.LabelFrame(tab, text="1. Key source for encryption", padding=8)
        f1.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        f1.columnconfigure(1, weight=1)
        rb1 = ttk.Radiobutton(f1, text="Get a new key from the server", value="server",
                              variable=self.v["aes_source"])
        rb1.grid(row=0, column=0, sticky="w")
        self._button(f1, "aes_getkey", "Get New AES Key", self.do_get_aes_key, 0, 1, sticky="w", padx=8)
        ttk.Label(f1, textvariable=self.aes_status).grid(row=0, column=2, padx=10)
        rb2 = ttk.Radiobutton(f1, text="Load an existing AES key file (Base64)", value="file",
                              variable=self.v["aes_source"])
        rb2.grid(row=1, column=0, columnspan=3, sticky="w")
        self.inputs += [rb1, rb2]
        self._path_row(f1, 2, "AES key file", "aes_keyfile", self.browse_aes_keyfile)
        f2 = ttk.LabelFrame(tab, text="2. Encrypt a file locally", padding=8)
        f2.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        f2.columnconfigure(1, weight=1)
        self._path_row(f2, 0, "File to encrypt", "aes_in", self.browse_aes_in)
        self._path_row(f2, 1, "Encrypted output (.enc)", "aes_out", self.browse_aes_out)
        self._button(f2, "aes_encrypt", "Encrypt File", self.do_encrypt_file, 2, sticky="w", pady=6)
        ttk.Label(f2, text="A server key is saved as <name>.key next to the .enc file. "
                           "An existing key file is not copied or changed.") \
            .grid(row=2, column=1, sticky="w", padx=6)
        ttk.Label(tab, textvariable=self.hint["aes"], style="Hint.TLabel").grid(row=2, column=0, sticky="w")
        f3 = ttk.LabelFrame(tab, text="3. Decrypt with the server", padding=8)
        f3.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        f3.columnconfigure(1, weight=1)
        self._path_row(f3, 0, "Encrypted file (.enc)", "aes_dec_enc", self.browse_dec_enc)
        self._path_row(f3, 1, "Key file (.key)", "aes_dec_key", self.browse_dec_key)
        self._path_row(f3, 2, "Decrypted output", "aes_dec_out", self.browse_dec_out)
        self._button(f3, "aes_decrypt", "Decrypt File", self.do_decrypt_file, 3, sticky="w", pady=6)

    def _build_hmac_tab(self, tab) -> None:
        f1 = ttk.LabelFrame(tab, text="1. Key from the server", padding=8)
        f1.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self._button(f1, "hmac_getkey", "Get HMAC Key", self.do_get_hmac_key, 0, sticky="w")
        ttk.Label(f1, textvariable=self.hmac_status).grid(row=0, column=1, padx=10)
        f2 = ttk.LabelFrame(tab, text="2. Compute an HMAC locally", padding=8)
        f2.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        f2.columnconfigure(1, weight=1)
        self._path_row(f2, 0, "File", "hmac_in", self.browse_hmac_in)
        self._path_row(f2, 1, "HMAC output (.hmac)", "hmac_out", lambda: self.save_into("hmac_out", ".hmac"))
        self._path_row(f2, 2, "Key output (.hmackey)", "hmac_outkey", lambda: self.save_into("hmac_outkey", ".hmackey"))
        self._button(f2, "hmac_compute", "Compute HMAC", self.do_compute_hmac, 3, sticky="w", pady=6)
        ttk.Label(tab, textvariable=self.hint["hmac"], style="Hint.TLabel").grid(row=2, column=0, sticky="w")
        f3 = ttk.LabelFrame(tab, text="3. Verify with the server", padding=8)
        f3.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        f3.columnconfigure(1, weight=1)
        self._path_row(f3, 0, "Original file", "hmac_v_in", self.browse_hmac_v_in)
        self._path_row(f3, 1, "HMAC file (.hmac)", "hmac_v_mac", lambda: self.open_into("hmac_v_mac", ".hmac"))
        self._path_row(f3, 2, "Key file (.hmackey)", "hmac_v_key", lambda: self.open_into("hmac_v_key", ".hmackey"))
        self._button(f3, "hmac_verify", "Verify HMAC", self.do_verify_hmac, 3, sticky="w", pady=6)
        self.hmac_label = ttk.Label(f3, textvariable=self.hmac_result, style="Big.TLabel")
        self.hmac_label.grid(row=3, column=1, columnspan=2, sticky="w", padx=10)

    # ---- state and refresh -----------------------------------------------
    def ui_state(self) -> UiState:
        return UiState(
            busy=self.busy, report=self.s.report,
            fields={k: v.get() for k, v in self.v.items()},
            recipient_cert_user=self.s.recipient_cert.username if self.s.recipient_cert else None,
            own_cert_user=self.s.own_cert.username if self.s.own_cert else None,
            aes_key_present=self.s.aes_key.present, hmac_key_present=self.s.hmac_key.present,
            recovered_present=self.s.recovered_key_b64 is not None)

    def schedule_refresh(self) -> None:
        if self._refresh_pending or self.closing:
            return
        self._refresh_pending = True

        def run():
            self._refresh_pending = False
            self.refresh()
        self.root.after_idle(run)

    def refresh(self) -> None:
        if self.closing:
            return
        st = self.ui_state()
        enabled = compute_enabled(st)
        for name, button in self.buttons.items():
            button.state(["!disabled"] if enabled[name] else ["disabled"])
        for w in self.inputs:
            w.state(["!disabled"] if enabled["inputs"] else ["disabled"])
        for k, text in compute_hints(st).items():
            self.hint[k].set(text)
        self.aes_status.set("AES key held (single use)." if st.aes_key_present else "No AES key held.")
        self.hmac_status.set("HMAC key held (single use)." if st.hmac_key_present else "No HMAC key held.")

    def startup_notices(self) -> None:
        self.say("info", "Ready. Keys and private values are never written to this log.")
        for cap in ("network", "aes", "hmac", "cert"):
            why = self.s.report.why_not(cap)
            if why:
                self.say("error", why)
        stray = find_stray_files([self.s.out_dir, self.s.recv_dir])
        if stray:
            self.say("warn", "Leftover temporary/backup files from an interrupted write were found "
                             "(they were NOT deleted): " + ", ".join(p.name for p in stray))

    def say(self, tag: str, text: str) -> None:
        if self.closing:
            return
        self.status.configure(state="normal")
        self.status.insert("end", time.strftime("%H:%M:%S  ") + text + "\n", tag)
        self.status.configure(state="disabled")
        self.status.see("end")

    # ---- file dialogs ----------------------------------------------------
    def _open(self, title, initial: Path, patterns=(("All files", "*.*"),)) -> str:
        return filedialog.askopenfilename(parent=self.root, title=title, initialdir=str(initial),
                                          filetypes=list(patterns))

    def _save(self, title, initial: Path, initialfile="", ext="") -> str:
        kw = dict(parent=self.root, title=title, initialdir=str(initial), initialfile=initialfile,
                  defaultextension=ext)
        try:
            return filedialog.asksaveasfilename(confirmoverwrite=False, **kw)   # we confirm ourselves
        except tk.TclError:
            return filedialog.asksaveasfilename(**kw)

    def _set(self, key: str, path: str) -> None:
        if path:
            self.v[key].set(os.path.normpath(path))

    def browse_cipher(self):
        self._set("elg_cipher", self._open("El Gamal ciphertext file", self.s.recv_dir,
                                           (("Text files", "*.txt"), ("All files", "*.*"))))

    def browse_private(self):
        self._set("elg_priv", self._open("Private exponent file (a)", self.s.base_dir,
                                         (("Text files", "*.txt"), ("All files", "*.*"))))

    def browse_elg_keyfile(self):
        self._set("elg_keyfile", self._open("AES key file to encrypt (Base64)", self.s.out_dir,
                                            (("Key files", "*.key"), ("All files", "*.*"))))

    def browse_aes_keyfile(self):
        self._set("aes_keyfile", self._open("Existing AES key file (Base64)", self.s.out_dir,
                                            (("Key files", "*.key"), ("All files", "*.*"))))

    def browse_aes_in(self):
        p = self._open("File to encrypt", self.s.base_dir)
        if p:
            self._set("aes_in", p)
            self._set("aes_out", str(self.s.out_dir / (Path(p).name + ".enc")))

    def browse_aes_out(self):
        cur = Path(self.v["aes_out"].get() or self.s.out_dir / "file.enc")
        self._set("aes_out", self._save("Encrypted output", cur.parent, cur.name, ".enc"))

    def browse_dec_enc(self):
        p = self._open("Encrypted file", self.s.out_dir, (("Encrypted", "*.enc"), ("All files", "*.*")))
        if p:
            self._set("aes_dec_enc", p)
            sibling = key_path_for(Path(p))
            if sibling.is_file():
                self._set("aes_dec_key", str(sibling))
            self._set("aes_dec_out", str(default_decrypted_path(self.s.out_dir, Path(p))))

    def browse_dec_key(self):
        start = Path(self.v["aes_dec_enc"].get() or self.s.out_dir / "x").parent
        self._set("aes_dec_key", self._open("Key file", start, (("Key files", "*.key"), ("All files", "*.*"))))

    def browse_dec_out(self):
        cur = Path(self.v["aes_dec_out"].get() or self.s.out_dir / "decrypted.bin")
        self._set("aes_dec_out", self._save("Decrypted output", cur.parent, cur.name))

    def browse_hmac_in(self):
        p = self._open("File to authenticate", self.s.base_dir)
        if p:
            self._set("hmac_in", p)
            self._set("hmac_out", str(self.s.out_dir / (Path(p).name + ".hmac")))
            self._set("hmac_outkey", str(self.s.out_dir / (Path(p).name + ".hmackey")))

    def browse_hmac_v_in(self):
        p = self._open("Original file", self.s.base_dir)
        if p:
            self._set("hmac_v_in", p)
            for key, ext in (("hmac_v_mac", ".hmac"), ("hmac_v_key", ".hmackey")):
                for folder in (self.s.out_dir, Path(p).parent):
                    cand = folder / (Path(p).name + ext)
                    if cand.is_file():
                        self._set(key, str(cand))
                        break

    def save_into(self, key: str, ext: str):
        cur = Path(self.v[key].get() or self.s.out_dir / ("file" + ext))
        self._set(key, self._save("Output file", cur.parent, cur.name, ext))

    def open_into(self, key: str, ext: str):
        cur = Path(self.v[key].get() or self.s.out_dir / "x")
        self._set(key, self._open("Select file", cur.parent if cur.parent.exists() else self.s.out_dir,
                                  ((ext, "*" + ext), ("All files", "*.*"))))

    # ---- operation lifecycle -------------------------------------------------
    def begin(self, label: str, work: Callable, outputs: Iterable[Path] = (),
              on_success: Optional[Callable] = None, on_error: Optional[Callable] = None,
              on_cancel: Optional[Callable] = None) -> None:
        """Plan -> confirm -> execute. Runs on the UI thread up to the worker start."""
        if self.busy or self.closing:
            return
        existing = OutputPlan([Path(p) for p in outputs]).existing()
        if existing:
            names = "\n".join(f"  • {p.name}" for p in existing)
            if not messagebox.askyesno("Replace existing files?",
                                       f"These files already exist and will be replaced:\n\n{names}\n\nContinue?",
                                       icon="warning", parent=self.root):
                self.say("info", f"{label}: cancelled; nothing was written.")
                if on_cancel:
                    on_cancel()
                self.refresh()
                return
        self.busy = True
        self.progress.start(12)
        self.refresh()
        self.say("info", f"{label}…")

        def run():
            try:
                outcome = ("ok", work(existing))
            except BaseException as exc:          # noqa: BLE001 - everything goes back to the UI
                outcome = ("err", exc)
            self.queue.put((label, outcome[0], outcome[1], on_success, on_error))
        threading.Thread(target=run, daemon=True).start()

    def poll(self) -> None:
        if self.closing:
            return
        try:
            while True:
                label, kind, payload, on_success, on_error = self.queue.get_nowait()
                self.finish(label, kind, payload, on_success, on_error)
        except queue.Empty:
            pass
        self.poll_id = self.root.after(POLL_MS, self.poll)

    def finish(self, label, kind, payload, on_success, on_error) -> None:
        self.busy = False
        self.progress.stop()
        if kind == "ok":
            self.render_result(payload)
            if on_success:
                on_success(payload)
        else:
            self.render_error(label, payload)
            if on_error:
                on_error(payload)
        self.refresh()

    def render_result(self, res) -> None:
        if isinstance(res, HmacResult):
            tag = {"VERIFIED": "ok", "FAILED": "warn", "ERROR": "error"}[res.outcome.value]
            self.hmac_result.set({"VERIFIED": "✔ VERIFIED", "FAILED": "⚠ FAILED (HMAC does not match)",
                                  "ERROR": "✖ ERROR"}[res.outcome.value])
            self.hmac_label.configure(foreground=COLORS[tag])
            self.say(tag, f"{res.outcome.value}: {res.message}")
            return
        self.say("ok", res.message)
        for w in res.warnings:
            self.say("warn", "Security warning: " + w)
        for n in res.notes:
            self.say("info", n)
        if res.warnings:
            messagebox.showwarning("Security warning", "\n\n".join(res.warnings), parent=self.root)

    def render_error(self, label: str, exc: BaseException) -> None:
        if isinstance(exc, NoCertificateError):
            self.say("info", "no certificate for that user")
        elif isinstance(exc, CertificateRejected):
            self.say("warn", f"Certificate REJECTED, not trusted and not used. {exc}")
        elif isinstance(exc, PartialWriteError):
            self.say("error", str(exc))
            messagebox.showerror("Files may be in a mixed state", str(exc), parent=self.root)
        elif isinstance(exc, ClientError):
            self.say("error", f"{label} failed: {exc}")
        else:
            self.say("error", f"{label} failed unexpectedly: {type(exc).__name__}: {exc}")

    def conn(self) -> Conn:
        return Conn.from_fields(self.v["host"].get().strip(), self.v["port"].get(),
                                self.v["username"].get().strip())

    def guard(self, fn) -> None:
        """Run a UI-thread preparation step, reporting client-side errors without a connection."""
        try:
            fn()
        except ClientError as exc:
            self.say("error", str(exc))

    # ---- actions: certificate + El Gamal ---------------------------------------
    def do_fetch_recipient(self) -> None:
        def go():
            conn = self.conn()
            who = validate_cert_username(self.v["recipient"].get().strip())
            self.s.recipient_cert = None
            self.cert_status.set(f"Fetching certificate for {who}…")
            self.begin("Fetch & verify certificate", lambda ap: fetch_and_verify_certificate(
                self.s, conn, who, "recipient", ap), [self.s.cert_path(who)],
                on_cancel=lambda: self.cert_status.set("No recipient certificate yet."),
                on_success=lambda r: self.cert_status.set(f"✔ Valid certificate for {who}."),
                on_error=lambda e: self.cert_status.set(
                    "No certificate for that user." if isinstance(e, NoCertificateError)
                    else f"✖ Not trusted: {e}"))
        self.guard(go)

    def do_encrypt_key(self) -> None:
        who = self.v["recipient"].get().strip()      # snapshot on the UI thread; workers never touch Tk
        key_file = Path(self.v["elg_keyfile"].get()) if self.v["elg_source"].get() == "file" else None
        self.guard(lambda: self.begin(
            "Encrypt AES key", lambda ap: encrypt_aes_key_for_recipient(self.s, who, ap, key_file),
            list(elgamal_output_paths(self.s, who))))

    def do_fetch_own(self) -> None:
        def go():
            conn = self.conn()
            me = validate_cert_username(self.v["username"].get().strip(), "Your username (used as your Andrew ID)")
            self.s.own_cert = None
            saved = load_saved_certificate(self.s, me)           # revalidated in this session (D4)
            if saved is not None:
                self.s.own_cert = saved
                self.own_status.set(f"✔ Saved certificate for {me} revalidated.")
                self.say("ok", f"Saved certificate for '{me}' passed full verification again; no server request needed.")
                self.refresh()
                return
            self.own_status.set(f"Fetching certificate for {me}…")
            self.begin("Fetch & verify own certificate", lambda ap: fetch_and_verify_certificate(
                self.s, conn, me, "own", ap), [self.s.cert_path(me)],
                on_cancel=lambda: self.own_status.set("No own certificate yet."),
                on_success=lambda r: self.own_status.set(f"✔ Valid certificate for {me}."),
                on_error=lambda e: self.own_status.set(
                    "No certificate for that user." if isinstance(e, NoCertificateError)
                    else f"✖ Not trusted: {e}"))
        self.guard(go)

    def do_decrypt_key(self) -> None:
        cipher, priv = Path(self.v["elg_cipher"].get()), Path(self.v["elg_priv"].get())
        self.begin("Decrypt El Gamal key", lambda ap: decrypt_elgamal_key(self.s, cipher, priv),
                   on_success=lambda r: self.hide(), on_error=lambda e: self.hide())

    def reveal(self) -> None:
        if self.s.recovered_key_b64 is None:
            return
        self.key_display.set(self.s.recovered_key_b64.decode("ascii"))
        self._cancel_reveal_timer()
        self.reveal_timer = self.root.after(REVEAL_SECONDS * 1000, self.hide)

    def hide(self) -> None:
        self._cancel_reveal_timer()
        self.key_display.set(MASK if self.s.recovered_key_b64 is not None else "")

    def _cancel_reveal_timer(self) -> None:
        if self.reveal_timer is not None:
            self.root.after_cancel(self.reveal_timer)
            self.reveal_timer = None

    def do_save_recovered(self) -> None:
        self.guard(lambda: self.begin("Save recovered key", lambda ap: save_recovered_key(self.s, ap),
                                      [recovered_key_path(self.s)]))

    # ---- actions: AES-GCM ----------------------------------------------------
    def do_get_aes_key(self) -> None:
        self.guard(lambda: self.begin("Get AES key", lambda ap, c=self.conn(): get_aes_key(self.s, c)))

    def do_encrypt_file(self) -> None:
        src, enc = Path(self.v["aes_in"].get()), Path(self.v["aes_out"].get())
        key_file = Path(self.v["aes_keyfile"].get()) if self.v["aes_source"].get() == "file" else None
        outputs = [enc] if key_file else [enc, key_path_for(enc)]     # only .enc with an existing key
        self.begin("Encrypt file", lambda ap: encrypt_file(self.s, src, enc, ap, key_file), outputs)

    def do_decrypt_file(self) -> None:
        enc, key, out = (Path(self.v[k].get()) for k in ("aes_dec_enc", "aes_dec_key", "aes_dec_out"))
        self.guard(lambda: self.begin(
            "Decrypt file", lambda ap, c=self.conn(): decrypt_file(self.s, c, enc, key, out, ap), [out]))

    # ---- actions: HMAC ---------------------------------------------------------
    def do_get_hmac_key(self) -> None:
        self.guard(lambda: self.begin("Get HMAC key", lambda ap, c=self.conn(): get_hmac_key(self.s, c)))

    def do_compute_hmac(self) -> None:
        src, mac, key = (Path(self.v[k].get()) for k in ("hmac_in", "hmac_out", "hmac_outkey"))
        self.begin("Compute HMAC", lambda ap: compute_hmac_files(self.s, src, mac, key, ap), [mac, key])

    def do_verify_hmac(self) -> None:
        src, mac, key = (Path(self.v[k].get()) for k in ("hmac_v_in", "hmac_v_mac", "hmac_v_key"))

        def go():
            c = self.conn()
            self.hmac_result.set("Verifying…")
            self.hmac_label.configure(foreground=COLORS["info"])
            self.begin("Verify HMAC", lambda ap: verify_hmac_files(self.s, c, src, mac, key))
        self.guard(go)

    # ---- shutdown --------------------------------------------------------------
    def on_close(self) -> None:
        if self.busy and not messagebox.askokcancel(
                "Operation in progress", "An operation is still running. Close anyway?", parent=self.root):
            return
        self.shutdown()
        self.root.destroy()

    def shutdown(self) -> None:
        """Stop timers, discard late worker results, and clear every in-memory secret."""
        self.closing = True
        self._cancel_reveal_timer()
        self.progress.stop()
        if self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
            self.poll_id = None
        self.s.clear_secrets()


# ===========================================================================
# Entry point
# ===========================================================================

def main() -> None:
    session = Session(BASE_DIR)
    session.start()
    root = tk.Tk()
    App(root, session)
    root.mainloop()


if __name__ == "__main__":
    main()
