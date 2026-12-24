"""ML-DSA private keys: RFC 9881 PKCS#8 (seed and both forms) and PKCS#8 PBES2 encryption.

`cryptography` loads only the seed form, so this module parses PKCS#8 and EncryptedPrivateKeyInfo with a small
strict DER reader and builds the key with `from_seed_bytes`.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import os
import re

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .core import ALGORITHM_INFO, DEFAULT_ALGORITHM, FormatError, Unsupported, algorithm_info, owner, unavailable

PrivateKey = mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey

MAX_KEY_FILE = 16384
PBKDF2_ITERATIONS = 600_000
MAX_PBKDF2_ITERATIONS = 10_000_000
SEED_SIZE = 32

OID_PBES2 = "1.2.840.113549.1.5.13"
OID_PBKDF2 = "1.2.840.113549.1.5.12"
OID_HMAC_SHA1 = "1.2.840.113549.2.7"
OID_HMAC_SHA256 = "1.2.840.113549.2.9"
AES_CBC = {"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}
OID_AES256_CBC = "2.16.840.1.101.3.4.1.42"
PRFS = {OID_HMAC_SHA1: hashes.SHA1, OID_HMAC_SHA256: hashes.SHA256}
PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n?-----END \1-----")
KEY_LABEL = re.compile(rb"SDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n")
KEY_BLOCK = re.compile(rb"-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+/=]+\n)+-----END \1-----\n*")


# --- Strict DER -----------------------------------------------------------------------------------------------

def _read(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """One TLV at pos: (tag, value, end). Rejects indefinite and non-minimal lengths."""
    if pos + 2 > len(data):
        raise ValueError("Truncated DER")
    tag, first = data[pos], data[pos + 1]
    if tag & 0x1F == 0x1F:
        raise ValueError("Unsupported DER tag")
    pos += 2
    if first < 0x80:
        length = first
    else:
        width = first & 0x7F
        if width == 0 or width > 4 or pos + width > len(data):
            raise ValueError("Unsupported DER length")
        length = int.from_bytes(data[pos:pos + width], "big")
        if length < 0x80 or data[pos] == 0:
            raise ValueError("Non-minimal DER length")
        pos += width
    end = pos + length
    if end > len(data):
        raise ValueError("Truncated DER")
    return tag, data[pos:end], end


def _one(data: bytes, tag: int) -> bytes:
    """The value of a DER encoding that is exactly one TLV with the given tag."""
    found, value, end = _read(data)
    if found != tag or end != len(data):
        raise ValueError("Unexpected DER structure")
    return value


def _children(value: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(value):
        tag, inner, pos = _read(value, pos)
        out.append((tag, inner))
    return out


def _oid(value: bytes) -> str:
    if not value or value[-1] & 0x80:
        raise ValueError("Malformed OID")
    arcs, n, fresh = [], 0, True
    for byte in value:
        if fresh and byte == 0x80:
            raise ValueError("Non-minimal OID")
        n = (n << 7) | (byte & 0x7F)
        fresh = not byte & 0x80
        if fresh:
            arcs.append(n)
            n = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in (first, arcs[0] - 40 * first, *arcs[1:]))


def _integer(value: bytes) -> int:
    if not value or (len(value) > 1 and (value[0], value[1] & 0x80) in ((0, 0), (0xFF, 0x80))):
        raise ValueError("Malformed DER INTEGER")
    return int.from_bytes(value, "big", signed=True)


def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        return bytes((tag, n)) + value
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(raw))) + raw + value


def _encode_oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for arc in [40 * arcs[0] + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _algorithm_identifier(value: bytes) -> tuple[str, list[tuple[int, bytes]]]:
    parts = _children(value)
    if not parts or parts[0][0] != 0x06 or len(parts) > 2:
        raise ValueError("Malformed AlgorithmIdentifier")
    return _oid(parts[0][1]), parts[1:]


# --- PEM ------------------------------------------------------------------------------------------------------

def _pem_blocks(data: bytes) -> list[tuple[str, bytes]]:
    out = []
    for match in PEM.finditer(data):
        body = re.sub(rb"\r?\n", b"", match[2])
        try:
            der = base64.b64decode(body, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("Malformed PEM Base64") from exc
        out.append((match[1].decode("ascii"), der))
    return out


def _pem(label: str, der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n"


# --- Keys -----------------------------------------------------------------------------------------------------

def _secret(passphrase: str | bytes) -> bytes:
    secret = passphrase.encode("utf-8") if isinstance(passphrase, str) else bytes(passphrase)
    if not secret:
        raise ValueError("Passphrase must be nonempty")
    return secret


def generate_key(algorithm: str = DEFAULT_ALGORITHM) -> PrivateKey:
    """A new random ML-DSA private key (`mldsa87` by default)."""
    info = algorithm_info(algorithm)
    try:
        return info.private_class.generate()
    except UnsupportedAlgorithm as exc:
        raise Unsupported(unavailable(info), algorithm=info.name) from exc


def key_from_seed(seed: bytes, algorithm: str = DEFAULT_ALGORITHM) -> PrivateKey:
    if len(seed) != SEED_SIZE:
        raise ValueError("An ML-DSA seed is 32 octets")
    info = algorithm_info(algorithm)
    try:
        return info.private_class.from_seed_bytes(bytes(seed))
    except UnsupportedAlgorithm as exc:
        raise Unsupported(unavailable(info), algorithm=info.name) from exc


def key_algorithm(key: object) -> str:
    """`mldsa65` or `mldsa87` for a private key, a public key object, or raw public key bytes (by length)."""
    for info in ALGORITHM_INFO.values():
        if isinstance(key, (info.private_class, info.public_class)):
            return info.name
    if isinstance(key, (bytes, bytearray, memoryview)):
        for info in ALGORITHM_INFO.values():
            if len(key) == info.public_size:
                return info.name
        raise ValueError("Expected a raw ML-DSA-65 (1952-octet) or ML-DSA-87 (2592-octet) public key")
    raise TypeError("Expected an ML-DSA private key, public key or raw public key bytes")


def raw_public_key(key: object) -> bytes:
    """Raw public key bytes of a private key, public key object or raw public key (validated by length)."""
    key_algorithm(key)
    if isinstance(key, (bytes, bytearray, memoryview)):
        return bytes(key)
    if hasattr(key, "public_key"):
        key = key.public_key()
    return key.public_bytes_raw()


def expanded_prefix(seed: bytes, public: bytes, algorithm: str) -> bytes:
    """rho || K || tr: the first 128 octets of the FIPS 204 expanded private key for this seed."""
    info = algorithm_info(algorithm)
    expanded = hashlib.shake_256(seed + bytes((info.k, info.l))).digest(128)
    return expanded[:32] + expanded[96:128] + hashlib.shake_256(public).digest(64)


def _private_key_info(der: bytes) -> PrivateKey:
    parts = _children(_one(der, 0x30))
    if len(parts) < 3 or parts[0][0] != 0x02 or parts[1][0] != 0x30 or parts[2][0] != 0x04:
        raise ValueError("Malformed PKCS#8 PrivateKeyInfo")
    version = _integer(parts[0][1])
    oid, params = _algorithm_identifier(parts[1][1])
    if params:
        raise ValueError("ML-DSA AlgorithmIdentifier parameters must be absent")
    info = next((i for i in ALGORITHM_INFO.values() if i.oid == oid), None)
    if info is None:
        raise ValueError(f"Unsupported private key algorithm {oid}; expected ML-DSA-65 or ML-DSA-87")
    rest = parts[3:]
    public = None
    if rest and rest[0][0] == 0xA0:
        rest = rest[1:]
    if rest and rest[0][0] in (0x81, 0xA1):
        if version != 1:
            raise ValueError("A PKCS#8 public key requires version 2")
        value = rest[0][1]
        if rest[0][0] == 0xA1:
            value = _one(value, 0x03)
        if not value or value[0] != 0:
            raise ValueError("Malformed PKCS#8 public key")
        public = value[1:]
        rest = rest[1:]
    if rest or version not in (0, 1):
        raise ValueError("Malformed PKCS#8 PrivateKeyInfo")
    tag, inner, end = _read(parts[2][1])
    if end != len(parts[2][1]):
        raise ValueError("Malformed ML-DSA private key")
    if tag == 0x80:
        seed, expanded = inner, None
    elif tag == 0x30:
        both = _children(inner)
        if len(both) != 2 or both[0][0] != 0x04 or both[1][0] != 0x04:
            raise ValueError("Malformed ML-DSA private key (both form)")
        seed, expanded = both[0][1], both[1][1]
    elif tag == 0x04:
        raise ValueError("ML-DSA expanded-only private keys are refused; export the key with its seed")
    else:
        raise ValueError("Malformed ML-DSA private key")
    if len(seed) != SEED_SIZE:
        raise ValueError("An ML-DSA seed is 32 octets")
    key = key_from_seed(seed, info.name)
    derived = key.public_key().public_bytes_raw()
    if expanded is not None:
        if len(expanded) != info.expanded_size or not hmac.compare_digest(
                expanded[:128], expanded_prefix(seed, derived, info.name)):
            raise ValueError("The expanded ML-DSA private key does not match its seed")
    if public is not None and public != derived:
        raise ValueError("The PKCS#8 public key does not match the private key")
    return key


def _decrypt(der: bytes, passphrase: bytes) -> bytes:
    parts = _children(_one(der, 0x30))
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x04:
        raise ValueError("Malformed EncryptedPrivateKeyInfo")
    oid, params = _algorithm_identifier(parts[0][1])
    if oid != OID_PBES2 or len(params) != 1 or params[0][0] != 0x30:
        raise ValueError("Unsupported key encryption; expected PKCS#5 PBES2")
    scheme = _children(params[0][1])
    if len(scheme) != 2 or scheme[0][0] != 0x30 or scheme[1][0] != 0x30:
        raise ValueError("Malformed PBES2 parameters")
    kdf, kdf_params = _algorithm_identifier(scheme[0][1])
    if kdf != OID_PBKDF2 or len(kdf_params) != 1 or kdf_params[0][0] != 0x30:
        raise ValueError("Unsupported key derivation; expected PBKDF2")
    fields = _children(kdf_params[0][1])
    if len(fields) < 2 or fields[0][0] != 0x04 or fields[1][0] != 0x02:
        raise ValueError("Malformed PBKDF2 parameters")
    salt, iterations, rest = fields[0][1], _integer(fields[1][1]), fields[2:]
    key_length = None
    if rest and rest[0][0] == 0x02:
        key_length = _integer(rest[0][1])
        rest = rest[1:]
    prf = hashes.SHA1
    if rest and rest[0][0] == 0x30:
        prf_oid, prf_params = _algorithm_identifier(rest[0][1])
        if prf_oid not in PRFS or (prf_params and prf_params != [(0x05, b"")]):
            raise ValueError("Unsupported PBKDF2 PRF; expected HMAC-SHA256 or HMAC-SHA1")
        prf = PRFS[prf_oid]
        rest = rest[1:]
    if rest or not 1 <= iterations <= MAX_PBKDF2_ITERATIONS:
        raise ValueError("Malformed or unsupported PBKDF2 parameters")
    cipher, cipher_params = _algorithm_identifier(scheme[1][1])
    if cipher not in AES_CBC or len(cipher_params) != 1 or cipher_params[0][0] != 0x04:
        raise ValueError("Unsupported key encryption cipher; expected AES-CBC")
    size, iv = AES_CBC[cipher], cipher_params[0][1]
    if len(iv) != 16 or (key_length is not None and key_length != size):
        raise ValueError("Malformed AES-CBC parameters")
    ciphertext = parts[1][1]
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("Malformed encrypted private key")
    secret = PBKDF2HMAC(prf(), size, salt, iterations).derive(passphrase)
    decryptor = Cipher(algorithms.AES(secret), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise ValueError("Wrong passphrase or corrupt encrypted private key") from exc


def load_private_key(data: bytes | str, passphrase: str | bytes | None = None) -> PrivateKey:
    """Load a bare ML-DSA private key from a PEM `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY` (RFC 9881 PKCS#8). It
    ignores the label of an SDPP key file: `load_key_file` says which domain and selector the key signs for.

    The seed form and the `both` form (whose expanded key must match the seed) are accepted; the expanded-only
    form is refused. Encrypted keys use PBES2 with PBKDF2 (HMAC-SHA256 or HMAC-SHA1) and AES-128/192/256-CBC.
    Anything else, a raw seed included, is refused.
    """
    raw = data.encode("ascii") if isinstance(data, str) else bytes(data)
    blocks = [(label, der) for label, der in _pem_blocks(raw) if label in ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY")]
    if len(blocks) != 1:
        raise ValueError("Expected one PEM PRIVATE KEY or ENCRYPTED PRIVATE KEY block")
    label, der = blocks[0]
    try:
        if label == "ENCRYPTED PRIVATE KEY":
            if passphrase is None:
                raise ValueError("This private key is encrypted; a passphrase is required")
            der = _decrypt(der, _secret(passphrase))
        key = _private_key_info(der)
    except Unsupported:
        raise
    except ValueError as exc:
        raise ValueError(f"Cannot load private key: {exc}") from exc
    return key


def seed_pkcs8(key: PrivateKey) -> bytes:
    """Seed-only RFC 9881 PKCS#8 DER."""
    info = algorithm_info(key_algorithm(key))
    seed = key.private_bytes_raw()
    algorithm = _tlv(0x30, _encode_oid(info.oid))
    return _tlv(0x30, bytes.fromhex("020100") + algorithm + _tlv(0x04, _tlv(0x80, seed)))


def export_private_key(key: PrivateKey, domain: str, selector: str, passphrase: str | bytes | None = None) -> str:
    """The private key file for `load_key_file`: the domain and selector the key signs for, then seed-only PKCS#8
    PEM; with a passphrase, PBES2 / PBKDF2-HMAC-SHA256 (600,000) / AES-256-CBC."""
    owner(domain, selector)
    return f"SDPP-Domain: {domain}\nSDPP-Selector: {selector}\n\n{_export_pem(key, passphrase)}"


def _export_pem(key: PrivateKey, passphrase: str | bytes | None) -> str:
    der = seed_pkcs8(key)
    if passphrase is None:
        return _pem("PRIVATE KEY", der)
    salt, iv = os.urandom(16), os.urandom(16)
    secret = PBKDF2HMAC(hashes.SHA256(), 32, salt, PBKDF2_ITERATIONS).derive(_secret(passphrase))
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(secret), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padder.update(der) + padder.finalize()) + encryptor.finalize()
    pbkdf2 = _tlv(0x30, _encode_oid(OID_PBKDF2) + _tlv(0x30, _tlv(0x04, salt)
                                                       + _tlv(0x02, PBKDF2_ITERATIONS.to_bytes(3, "big"))
                                                       + _tlv(0x30, _encode_oid(OID_HMAC_SHA256) + b"\x05\x00")))
    aes = _tlv(0x30, _encode_oid(OID_AES256_CBC) + _tlv(0x04, iv))
    pbes2 = _tlv(0x30, _encode_oid(OID_PBES2) + _tlv(0x30, pbkdf2 + aes))
    return _pem("ENCRYPTED PRIVATE KEY", _tlv(0x30, pbes2 + _tlv(0x04, ciphertext)))


# --- Key files ------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyLabel:
    """What a private key file says about itself while it is still locked. The label is not authenticated; only the
    published key record proves that a key belongs to a domain and selector."""
    domain: str
    selector: str
    encrypted: bool


@dataclass(frozen=True)
class KeyFile:
    """An unlocked private key file: the key and the domain and selector it signs for."""
    domain: str
    selector: str
    key: PrivateKey


def _parse_key_file(data: bytes | str) -> tuple[KeyLabel, bytes]:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if len(raw) > MAX_KEY_FILE:
        raise FormatError(f"The key file is larger than {MAX_KEY_FILE} octets")
    text = raw.replace(b"\r\n", b"\n")
    label = KEY_LABEL.match(text)
    if label is None:
        raise FormatError('The key file must begin with the lines "SDPP-Domain: <domain>" and "SDPP-Selector: '
                          '<selector>", then an empty line. They say what the key signs for')
    domain, selector = label[1].decode("latin-1"), label[2].decode("latin-1")
    try:
        owner(domain, selector)
    except FormatError as exc:
        raise FormatError(f"The key file names an invalid domain or selector: {exc}") from exc
    pem = text[label.end():]
    block = KEY_BLOCK.fullmatch(pem)
    if block is None:
        raise FormatError("After its SDPP-Domain and SDPP-Selector lines, the key file must contain one PEM private "
                          "key and nothing else")
    return KeyLabel(domain, selector, block[1] != b"PRIVATE KEY"), pem


def key_file_label(data: bytes | str) -> KeyLabel:
    """The domain and selector of a private key file, and whether it is encrypted. Needs no passphrase and does not
    check the key itself. The file must be exactly two label lines, an empty line and one PEM private key:

        SDPP-Domain: example.org
        SDPP-Selector: key1

        -----BEGIN ENCRYPTED PRIVATE KEY-----
        ...
    """
    return _parse_key_file(data)[0]


def load_key_file(data: bytes | str, passphrase: str | bytes | None = None) -> KeyFile:
    """Read a labeled private key file: its label like `key_file_label`, then its key like `load_private_key`. Label
    errors are reported before a missing passphrase."""
    label, pem = _parse_key_file(data)
    return KeyFile(label.domain, label.selector, load_private_key(pem, passphrase))
