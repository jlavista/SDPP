"""Keys (API.md section 1): RFC 9881 PKCS#8 forms, PBES2 encryption, export and the publishing helpers."""

from pathlib import Path
import base64
import os

import pytest
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import sdpp
from sdpp import core, keys
from support import KEY65, KEY87, SEED87

DATA = Path(__file__).resolve().parent / "data"


def hex_file(name: str) -> bytes:
    return bytes.fromhex((DATA / name).read_text().strip())


def pem(der: bytes, label: str = "PRIVATE KEY") -> str:
    return keys._pem(label, der)


def pbes2(der: bytes, passphrase: bytes, *, cipher_oid: str, prf_oid: str | None, iterations: int = 2048,
          key_length: bool = False) -> str:
    """A test-local PBES2 encryptor, so the loader is not only tested against its own exporter."""
    size = keys.AES_CBC[cipher_oid]
    salt, iv = os.urandom(8), os.urandom(16)
    prf = keys.PRFS.get(prf_oid or keys.OID_HMAC_SHA1, keys.hashes.SHA256)
    secret = PBKDF2HMAC(prf(), size, salt, iterations).derive(passphrase)
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(secret), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padder.update(der) + padder.finalize()) + encryptor.finalize()
    fields = keys._tlv(0x04, salt) + keys._tlv(0x02, iterations.to_bytes(2, "big"))
    if key_length:
        fields += keys._tlv(0x02, bytes([size]))
    if prf_oid is not None:
        fields += keys._tlv(0x30, keys._encode_oid(prf_oid) + b"\x05\x00")
    kdf = keys._tlv(0x30, keys._encode_oid(keys.OID_PBKDF2) + keys._tlv(0x30, fields))
    enc = keys._tlv(0x30, keys._encode_oid(cipher_oid) + keys._tlv(0x04, iv))
    scheme = keys._tlv(0x30, keys._encode_oid(keys.OID_PBES2) + keys._tlv(0x30, kdf + enc))
    return pem(keys._tlv(0x30, scheme + keys._tlv(0x04, ciphertext)), "ENCRYPTED PRIVATE KEY")


@pytest.mark.parametrize("algorithm", ["mldsa65", "mldsa87"])
def test_rfc9881_example_forms(algorithm):
    public = hex_file(f"rfc-pk-{algorithm}.hex")
    for form in ("seed", "both"):
        key = sdpp.load_private_key(pem(hex_file(f"p8-{form}-{algorithm}.hex")))
        assert sdpp.key_algorithm(key) == algorithm
        assert sdpp.public_key(key) == public
        assert key.private_bytes_raw() == hex_file("seed.hex")
    with pytest.raises(ValueError, match="does not match its seed"):
        sdpp.load_private_key(pem(hex_file(f"p8-bothbad-{algorithm}.hex")))
    with pytest.raises(ValueError, match="expanded-only"):
        sdpp.load_private_key(pem(hex_file(f"p8-expanded-{algorithm}.hex")))


def test_seed_only_export_is_the_rfc9881_encoding():
    key = keys.key_from_seed(hex_file("seed.hex"), "mldsa87")
    assert keys.seed_pkcs8(key) == hex_file("p8-seed-mldsa87.hex")
    exported = sdpp.export_private_key(key, "example.org", "key1")
    assert exported.startswith("SDPP-Domain: example.org\nSDPP-Selector: key1\n\n-----BEGIN PRIVATE KEY-----\n")
    assert exported.endswith("-----END PRIVATE KEY-----\n")
    assert serialization.load_pem_private_key(exported.encode(), None).private_bytes_raw() == key.private_bytes_raw()


@pytest.mark.parametrize("key", [KEY87, KEY65], ids=["mldsa87", "mldsa65"])
def test_encrypted_export_round_trips_and_is_standard_pbes2(key):
    exported = sdpp.export_private_key(key, "example.org", "key1", "correct horse")
    assert sdpp.key_file_label(exported) == sdpp.KeyLabel("example.org", "key1", True)
    assert "\n\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n" in exported
    der = keys._pem_blocks(exported.encode())[0][1]
    for oid in (keys.OID_PBES2, keys.OID_PBKDF2, keys.OID_HMAC_SHA256, keys.OID_AES256_CBC):
        assert keys._encode_oid(oid) in der
    assert (600_000).to_bytes(3, "big") in der
    loaded = sdpp.load_key_file(exported, "correct horse")
    assert (loaded.domain, loaded.selector) == ("example.org", "key1")
    assert loaded.key.private_bytes_raw() == key.private_bytes_raw()
    assert sdpp.key_algorithm(loaded.key) == sdpp.key_algorithm(key)
    for passphrase, message in ((None, "passphrase is required"), ("", "nonempty"), ("wrong", "Cannot load private key")):
        with pytest.raises(ValueError, match=message):
            sdpp.load_key_file(exported, passphrase)
    for domain, selector in (("", "key1"), ("example.org", ""), ("Example.org", "key1"), ("example.org\nX", "key1")):
        with pytest.raises(sdpp.FormatError):
            sdpp.export_private_key(key, domain, selector)
    other = serialization.load_pem_private_key(exported.encode(), b"correct horse")
    assert other.private_bytes_raw() == key.private_bytes_raw()
    assert sdpp.export_private_key(key, "example.org", "key1", "correct horse") != exported  # fresh salt and IV


@pytest.mark.parametrize(("cipher", "prf", "key_length"), [
    ("2.16.840.1.101.3.4.1.2", None, False),  # AES-128-CBC, PBKDF2 default PRF (HMAC-SHA1)
    ("2.16.840.1.101.3.4.1.22", keys.OID_HMAC_SHA1, True),  # AES-192-CBC, explicit HMAC-SHA1 and keyLength
    ("2.16.840.1.101.3.4.1.42", keys.OID_HMAC_SHA256, False),
])
def test_pbes2_variants(cipher, prf, key_length):
    exported = pbes2(keys.seed_pkcs8(KEY65), b"pass phrase", cipher_oid=cipher, prf_oid=prf, key_length=key_length)
    assert sdpp.load_private_key(exported, b"pass phrase").private_bytes_raw() == KEY65.private_bytes_raw()


def test_encrypted_key_refusals():
    exported = pbes2(keys.seed_pkcs8(KEY87), b"right", cipher_oid=keys.OID_AES256_CBC, prf_oid=keys.OID_HMAC_SHA256)
    with pytest.raises(ValueError, match="passphrase is required"):
        sdpp.load_private_key(exported)
    with pytest.raises(ValueError):
        sdpp.load_private_key(exported, "wrong")
    with pytest.raises(ValueError, match="nonempty"):
        sdpp.load_private_key(exported, "")
    md5 = pbes2(keys.seed_pkcs8(KEY87), b"right", cipher_oid=keys.OID_AES256_CBC, prf_oid="1.2.840.113549.2.5")
    with pytest.raises(ValueError, match="PBKDF2 PRF"):
        sdpp.load_private_key(md5, "right")


def test_only_one_pem_key_is_read():
    # ML-DSA-44 and Ed25519 keys are refused by the key_files conformance cases.
    with pytest.raises(ValueError, match="one PEM"):
        sdpp.load_private_key(pem(keys.seed_pkcs8(KEY87)) + pem(keys.seed_pkcs8(KEY65)))
    # A raw seed is not a key file: a leftover 32-octet Ed25519 seed must not silently become an ML-DSA key.
    with pytest.raises(ValueError, match="one PEM"):
        sdpp.load_private_key(SEED87)


def test_generate_key():
    assert sdpp.key_algorithm(sdpp.generate_key()) == "mldsa87"
    assert sdpp.key_algorithm(sdpp.generate_key("mldsa65")) == "mldsa65"
    with pytest.raises(ValueError, match="Unknown algorithm"):
        sdpp.generate_key("mldsa44")


def test_publishing_helpers():
    public = sdpp.public_key(KEY87)
    assert len(public) == 2592 and len(sdpp.public_key(KEY65)) == 1952
    assert sdpp.key_algorithm(public) == "mldsa87" and sdpp.key_algorithm(KEY65.public_key()) == "mldsa65"
    with pytest.raises(ValueError):
        sdpp.key_algorithm(public[:-1])
    ph = sdpp.key_fingerprint(public)
    assert len(ph) == 88 and base64.b64decode(ph) == core.fingerprint(public)
    assert sdpp.key_fingerprint(KEY87) == ph
    assert sdpp.dns_name("example.org", "key1") == "key1._sdpp.example.org"
    assert sdpp.dns_txt_record(public) == f"v=SDPP1; a=mldsa87; ph={ph}"
    assert sdpp.dns_txt_record(KEY65).startswith("v=SDPP1; a=mldsa65; ph=")
    assert sdpp.revocation_txt_record() == "v=SDPP1; a=mldsa87; ph="
    assert sdpp.revocation_txt_record("mldsa65") == "v=SDPP1; a=mldsa65; ph="
    base = "https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3"
    assert sdpp.https_key_url("example.org", "key1", ph) == base + ".txt"
    prefix = "v=SDPP1; d=example.org; s=key1; a=mldsa87; "
    assert sdpp.https_key_file(public, "example.org", "key1") == prefix + f"ph={ph}\n"
    assert sdpp.https_key_file(public, "example.org", "key1", 1790812800) == prefix + f"ph={ph}; na=1790812800\n"
    assert sdpp.public_key_url("example.org", "key1", ph) == base + ".pub"
    assert sdpp.public_key_file(public, "example.org", "key1") == prefix + "p=" + base64.b64encode(public).decode() + "\n"
    for domain, selector in [("Example.org", "key1"), ("example", "key1"), ("example.org", "_key"),
                             ("example.123", "key1"), ("xn--a.org", "key1"), ("a" * 64 + ".org", "key1")]:
        with pytest.raises(sdpp.FormatError):
            sdpp.dns_name(domain, selector)


def test_signing_is_hedged_and_deterministic_is_unsupported():
    first = sdpp.sign_detached(b"x", "example.org", "key1", KEY87, time=0)
    second = sdpp.sign_detached(b"x", "example.org", "key1", KEY87, time=0)
    assert first != second and first.split(b"; b=")[0] == second.split(b"; b=")[0]
    with pytest.raises(sdpp.Unsupported, match="Deterministic"):
        sdpp.sign_detached(b"x", "example.org", "key1", KEY87, time=0, deterministic=True)
