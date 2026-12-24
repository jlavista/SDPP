"""Generate the private key file vectors: what a labeled key file may and may not look like.

The keys and passphrase are the public ones of fixtures/sdpp-test-vectors-00.json."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

import sdpp  # noqa: E402

OUT = ROOT / "fixtures" / "sdpp-keyfile-vectors-00.json"
VECTORS = json.loads((ROOT / "fixtures" / "sdpp-test-vectors-00.json").read_text("utf-8"))
ENCRYPTED = next(k for k in VECTORS["key_files"] if k["id"] == "mldsa87-pbes2-sha256-aes256")
PLAIN = next(v for v in VECTORS["vectors"] if v["id"] == "mldsa65-detached-source")
PEM, PASSPHRASE = PLAIN["private_key_pem"], ENCRYPTED["passphrase"]

LABEL, NAME, KEY, SIZE = "must begin with", "Invalid domain or selector", "one PEM private key", "larger than 16384"


def label(domain: str = "example.org", selector: str = "key2") -> str:
    return f"SDPP-Domain: {domain}\nSDPP-Selector: {selector}\n\n"


def accepted() -> list[dict]:
    long = ".".join(["a" * 63] * 3 + ["c" * 48, "org"])
    files = [
        ("encrypted", "An encrypted key, as exportPrivateKey writes it.", label(selector="key1") + ENCRYPTED["pem"], PASSPHRASE,
         "example.org", "key1", ENCRYPTED),
        ("plain", "An unencrypted key.", label() + PEM, None, "example.org", "key2", PLAIN),
        ("crlf", "CRLF line ends throughout.", (label() + PEM).replace("\n", "\r\n"), None, "example.org", "key2", PLAIN),
        ("crlf-label", "CRLF line ends in the label only, as an editor may leave them.", label().replace("\n", "\r\n") + PEM, None,
         "example.org", "key2", PLAIN),
        ("no-final-newline", "The last line has no line end, as secret stores may leave it.", label() + PEM.rstrip("\n"), None,
         "example.org", "key2", PLAIN),
        ("final-empty-lines", "Empty lines after the key.", label() + PEM + "\n\r\n", None, "example.org", "key2", PLAIN),
        ("passphrase-ignored", "A passphrase given for an unencrypted key is ignored.", label() + PEM, PASSPHRASE, "example.org",
         "key2", PLAIN),
        ("a-label", "An international domain is written as an A-label.", label("xn--fa-hia.example") + PEM, None,
         "xn--fa-hia.example", "key2", PLAIN),
        ("longest-name", "The DNS name of the key record has 253 octets.", label(long, "s1") + PEM, None, long, "s1", PLAIN),
        ("largest-file", "A file of 16384 octets.", (label() + PEM).ljust(16384, "\n"), None, "example.org", "key2", PLAIN),
    ]
    out = []
    for cid, description, text, passphrase, domain, selector, key in files:
        loaded = sdpp.load_key_file(text, passphrase)
        shown = sdpp.key_file_label(text)
        encrypted = key is ENCRYPTED
        assert (loaded.domain, loaded.selector) == (shown.domain, shown.selector) == (domain, selector), cid
        assert shown.encrypted == encrypted and sdpp.key_algorithm(loaded.key) == key["algorithm"], cid
        assert loaded.key.private_bytes_raw().hex() == key["seed_hex"], cid
        out.append({"id": cid, "description": description, "file": text, "passphrase": passphrase, "expect": "load",
                    "domain": domain, "selector": selector, "encrypted": encrypted, "algorithm": key["algorithm"],
                    "seed_hex": key["seed_hex"]})
    return out


def rejected() -> list[dict]:
    domain, selector, empty = "SDPP-Domain: example.org\n", "SDPP-Selector: key2\n", "\n"
    begin, body, end = PEM.split("\n", 1)[0], PEM.split("\n", 1)[1].rsplit("-----END", 1)[0], "-----END PRIVATE KEY-----\n"
    long = ".".join(["a" * 63] * 3 + ["c" * 49, "org"])
    files = [
        ("unlabeled", "A bare PEM key.", PEM, LABEL),
        ("unlabeled-encrypted", "A bare encrypted PEM key. The label is checked before a passphrase is needed.",
         ENCRYPTED["pem"], LABEL),
        ("empty-file", "An empty file.", "", LABEL),
        ("missing-domain", "No SDPP-Domain line.", selector + empty + PEM, LABEL),
        ("missing-selector", "No SDPP-Selector line.", domain + empty + PEM, LABEL),
        ("fields-swapped", "The fields in the other order.", selector + domain + empty + PEM, LABEL),
        ("domain-twice", "A repeated SDPP-Domain line.", domain + domain + selector + empty + PEM, LABEL),
        ("selector-twice", "A repeated SDPP-Selector line.", domain + selector + selector + empty + PEM, LABEL),
        ("unknown-field", "An unknown field after the selector.", domain + selector + "SDPP-Note: x\n" + empty + PEM, LABEL),
        ("comment-first", "A comment before the label.", "# my key\n" + domain + selector + empty + PEM, LABEL),
        ("empty-line-first", "An empty line before the label.", empty + domain + selector + empty + PEM, LABEL),
        ("byte-order-mark", "A byte order mark before the label.", "\ufeff" + label() + PEM, LABEL),
        ("lowercase-names", "Lowercase field names.", label().lower() + PEM, LABEL),
        ("no-space", "No space after the colon.", label().replace(": ", ":") + PEM, LABEL),
        ("no-empty-line", "No empty line between the label and the key.", domain + selector + PEM, LABEL),
        ("lone-cr", "Lone CR line ends.", (label() + PEM).replace("\n", "\r"), LABEL),
        ("two-empty-lines", "Two empty lines between the label and the key.", label() + empty + PEM, KEY),
        ("two-spaces", "Two spaces after the colon.", label(" example.org") + PEM, NAME),
        ("trailing-space", "A space after the selector.", label(selector="key2 ") + PEM, NAME),
        ("empty-domain", "An empty domain.", label("") + PEM, NAME),
        ("empty-selector", "An empty selector.", label(selector="") + PEM, NAME),
        ("uppercase-domain", "The domain is not lowercase.", label("Example.org") + PEM, NAME),
        ("final-dot", "The domain ends in a dot.", label("example.org.") + PEM, NAME),
        ("one-label", "The domain has one label.", label("localhost") + PEM, NAME),
        ("u-label", "The domain is not in A-label form.", label("fa\u00df.example") + PEM, NAME),
        ("dns-name", "The selector is a whole DNS name.", label(selector="key2._sdpp.example.org") + PEM, NAME),
        ("too-long-name", "The DNS name of the key record has 254 octets.", label(long, "s1") + PEM, NAME),
        ("numeric-host", "The domain is an IP address.", label("192.0.2.1") + PEM, "numeric host"),
        ("invalid-idna", "The domain has an invalid A-label.", label("xn--a.example") + PEM, "IDNA"),
        ("label-after-key", "The label follows the key.", PEM + label(), LABEL),
        ("no-key", "A label without a key.", label(), KEY),
        ("two-keys", "Two keys.", label() + PEM + PEM, KEY),
        ("key-and-certificate", "A second PEM block of another type.", label() + PEM + "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n", KEY),
        ("other-pem-type", "A PEM block of another type.", label() + PEM.replace("PRIVATE KEY", "RSA PRIVATE KEY"), KEY),
        ("mismatched-end", "BEGIN and END name different types.", label() + begin + "\n" + body + "-----END ENCRYPTED PRIVATE KEY-----\n", KEY),
        ("pem-header", "A header inside the PEM block.", label() + begin + "\nSDPP-Domain: example.net\n\n" + body + end, KEY),
        ("empty-line-in-key", "An empty line inside the PEM block.", label() + begin + "\n\n" + body + end, KEY),
        ("text-before-key", "Text between the label and the key.", label() + "my key\n" + PEM, KEY),
        ("text-after-key", "Text after the key.", label() + PEM + "my key\n", KEY),
        ("label-again", "The label again after the key.", label() + PEM + label("example.net"), KEY),
        ("space-after-end", "A space after the last line.", label() + PEM.rstrip("\n") + " \n", KEY),
        ("too-large", "A file of 16385 octets.", (label() + PEM).ljust(16385, "\n"), SIZE),
    ]
    out = []
    for cid, description, text, error in files:
        for read in (sdpp.key_file_label, sdpp.load_key_file):
            try:
                read(text)
            except sdpp.FormatError as exc:
                assert error in str(exc), (cid, exc)
            else:
                raise AssertionError(cid)
        out.append({"id": cid, "description": description, "file": text, "passphrase": None, "expect": "reject",
                    "error_contains": error})
    return out


if __name__ == "__main__":
    data = {
        "protocol": VECTORS["protocol"],
        "caveat": "TEST MATERIAL ONLY. Never publish these keys for a real domain.",
        "description": "Labeled private key files (libraries/API.md section 1). `file` is the exact text as UTF-8. keyFileLabel and "
                       "loadKeyFile both refuse every `reject` case, before a passphrase is needed, with an error containing "
                       "`error_contains`. Generated by python/tools/keyfile_vectors.py.",
        "cases": accepted() + rejected(),
    }
    assert len({case["id"] for case in data["cases"]}) == len(data["cases"])
    OUT.write_bytes((json.dumps(data, indent=2) + "\n").encode("ascii"))
