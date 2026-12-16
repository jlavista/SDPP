"""Write fixtures/sdpp-sigsum-vectors-00.json: Sigsum proof vectors for the key history's transparency logging
(draft-lavista-sdpp-00, "Transparency logging" and "Verifier behavior").

    python python/tools/sigsum_vectors.py [--sigsum-verify PATH]

Three test logs, four test witnesses and two test submitters (Ed25519 keys from fixed seeds) record the five entries
of examples/key-history/entries.txt among other leaves, and the proofs are written as sigsum-go v1.0.0 writes them.
Ed25519 signatures are deterministic, so every run writes the same file. With --sigsum-verify PATH (sigsum-verify
from sigsum-go v1.0.0), every proof, submitter.pub and policy case is also checked with sigsum-verify.
TEST MATERIAL ONLY: every seed in the output is public, and these logs and witnesses do not exist."""

from __future__ import annotations

import argparse
import base64
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "fixtures" / "sdpp-sigsum-vectors-00.json"
HISTORY = "examples/key-history/entries.txt"
BUILTIN = ROOT / "python" / "sdpp" / "sigsum_policies"
MAX_TIME = 253402300799  # 9999-12-31T23:59:59Z
LEAF_NAMESPACE = b"sigsum.org/v1/tree-leaf\0"

NAMES = ("log-a", "log-b", "log-x", "witness-a", "witness-b", "witness-c", "witness-x", "submitter",
         "other-submitter")
SEEDS = {name: hashlib.sha256(f"SDPP Sigsum test key {name}".encode()).digest() for name in NAMES}
PRIVATE = {name: Ed25519PrivateKey.from_private_bytes(seed) for name, seed in SEEDS.items()}
PUBLIC = {name: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) for name, key in PRIVATE.items()}


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def key_hash(name: str) -> bytes:
    return sha256(PUBLIC[name])


def sign(name: str, data: bytes) -> bytes:
    return PRIVATE[name].sign(data)


def ssh_line(name: str, comment: str = "", policy: str | None = None) -> str:
    """A key line as sigsum-key writes it, with an optional sigsum-policy option."""
    blob = b"".join(len(part).to_bytes(4, "big") + part for part in (b"ssh-ed25519", PUBLIC[name]))
    option = "" if policy is None else f'sigsum-policy="{policy}" '
    return f"{option}ssh-ed25519 {base64.b64encode(blob).decode()}{' ' + comment if comment else ''}"


# --- Merkle tree (RFC 9162, section 2.1) --------------------------------------------------------------------------

def node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\1" + left + right)


def split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def root_of(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return node(root_of(leaves[:k]), root_of(leaves[k:]))


def path_of(m: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) == 1:
        return []
    k = split(len(leaves))
    if m < k:
        return path_of(m, leaves[:k]) + [root_of(leaves[k:])]
    return path_of(m - k, leaves[k:]) + [root_of(leaves[:k])]


# --- Logs ---------------------------------------------------------------------------------------------------------

class Log:
    def __init__(self, name: str):
        self.name = name
        self.leaves: list[tuple[bytes, bytes, bytes]] = []  # checksum, signature, submitter key hash
        self.hashes: list[bytes] = []

    def add(self, message: bytes, submitter: str) -> int:
        checksum = sha256(message)
        signature = sign(submitter, LEAF_NAMESPACE + checksum)
        self.leaves.append((checksum, signature, key_hash(submitter)))
        self.hashes.append(sha256(b"\0" + checksum + signature + key_hash(submitter)))
        return len(self.leaves) - 1

    def checkpoint(self, size: int) -> str:
        origin = "sigsum.org/v1/tree/" + key_hash(self.name).hex()
        return f"{origin}\n{size}\n{base64.b64encode(root_of(self.hashes[:size])).decode()}\n"

    def proof(self, index: int, size: int, cosigners: list[tuple[str, int]], version: int = 2) -> str:
        """The proof of leaf `index` in the tree head of `size` leaves, cosigned by each (witness, time); a witness
        name ending in `!` gives a cosignature that does not verify."""
        checksum, signature, submitter = self.leaves[index]
        checkpoint = self.checkpoint(size)
        short = f"{checksum[:2].hex()} " if version == 1 else ""  # version 1 had two octets of the checksum
        lines = [f"version={version}", f"log={key_hash(self.name).hex()}",
                 f"leaf={short}{submitter.hex()} {signature.hex()}", "", f"size={size}",
                 f"root_hash={root_of(self.hashes[:size]).hex()}",
                 f"signature={sign(self.name, checkpoint.encode()).hex()}"]
        for witness, time in cosigners:
            data = f"cosignature/v1\ntime {time}\n{checkpoint}".encode()
            cosignature = sign(witness.rstrip("!"), data + (b"!" if witness.endswith("!") else b""))
            lines.append(f"cosignature={key_hash(witness.rstrip('!')).hex()} {time} {cosignature.hex()}")
        if size > 1:
            lines += ["", f"leaf_index={index}"] + [f"node_hash={h.hex()}" for h in path_of(index, self.hashes[:size])]
        return "\n".join(lines) + "\n"


# --- History, policies and submitters -----------------------------------------------------------------------------

LINES = (ROOT / HISTORY).read_text("ascii").split("\n")[:-1]
MESSAGES = [sha256(line.encode("ascii")) for line in LINES]
TIMES = [int(re.search(r"(?:^|; )t=([0-9]+)(?:;|$)", line).group(1)) for line in LINES]


def policy_text(name: str, body: list[str]) -> str:
    return "\n".join([f"# {name}: an SDPP test policy. TEST MATERIAL ONLY: these logs and witnesses do not exist.",
                      *body]) + "\n"


WITNESSES = [f"witness {w} {PUBLIC[w].hex()}" for w in ("witness-a", "witness-b", "witness-c")]
POLICIES = {
    "sdpp-test": policy_text("sdpp-test", [
        f"log {PUBLIC['log-a'].hex()} https://log-a.invalid",
        f"log {PUBLIC['log-b'].hex()}",
        f"witness witness-a {PUBLIC['witness-a'].hex()} https://witness-a.invalid",
        *WITNESSES[1:],
        "",
        "# Two of the three witnesses.",
        "group quorum-rule 2 witness-a witness-b witness-c",
        "quorum quorum-rule",
    ]),
    "sdpp-test-nested": policy_text("sdpp-test-nested", [
        f"log {PUBLIC['log-a'].hex()}",
        *WITNESSES,
        "# Both of witness-a and witness-b, or witness-c.",
        "group pair all witness-a witness-b",
        "group quorum-rule any pair witness-c",
        "quorum quorum-rule",
    ]),
    "sdpp-test-witness-b": policy_text("sdpp-test-witness-b", [
        f"log {PUBLIC['log-a'].hex()}",
        "\t".join(WITNESSES[1].split(" ")),
        "quorum witness-b",
    ]),
    "sdpp-test-none": policy_text("sdpp-test-none", [
        f"log {PUBLIC['log-a'].hex()}",
        "quorum none",
    ]),
}
SUBMITTERS = {"submitter": ssh_line("submitter", "sdpp test submitter") + "\n",
              "other-submitter": ssh_line("other-submitter", "sigsum key") + "\n"}


def build() -> dict[str, str]:
    """The proofs of the five entries in log-a, of entry #0 in log-b and in log-x (not in any policy), and proofs
    of entry #0 with other cosignatures."""
    a, b, x = Log("log-a"), Log("log-b"), Log("log-x")
    fillers = (sha256(f"another submitter's message {i}".encode()) for i in itertools.count())

    def fill(log: Log, n: int) -> None:
        for _ in range(n):
            log.add(next(fillers), "other-submitter")

    t = TIMES
    p: dict[str, str] = {}
    fill(a, 2)
    assert a.add(MESSAGES[0], "submitter") == 2
    p["entry-0"] = a.proof(2, 3, [("witness-a", t[0] + 20), ("witness-b", t[0] + 25), ("witness-c", t[0] + 60)])
    p["entry-0-one-cosignature"] = a.proof(2, 3, [("witness-a", t[0] + 20)])
    p["entry-0-failed-cosignature"] = a.proof(2, 3, [("witness-a", t[0] + 20), ("witness-b!", t[0] + 25)])
    p["entry-0-unknown-witness"] = a.proof(2, 3, [("witness-a", t[0] + 20), ("witness-x", t[0] + 25)])
    p["entry-0-time-overflow"] = a.proof(2, 3, [("witness-a", t[0] + 20), ("witness-b", MAX_TIME + 1)])
    fill(a, 1)
    assert a.add(MESSAGES[1], "submitter") == 4
    p["entry-1"] = a.proof(4, 5, [("witness-a", t[1] + 20), ("witness-c", t[1] + 40)])
    p["entry-1-version-1"] = a.proof(4, 5, [("witness-a", t[1] + 20), ("witness-c", t[1] + 40)], version=1)
    fill(a, 3)
    assert a.add(MESSAGES[2], "submitter") == 8
    p["entry-2"] = a.proof(8, 9, [("witness-a", t[2] + 30), ("witness-b", t[2] + 15), ("witness-c", t[2] + 90)])
    assert a.add(MESSAGES[3], "submitter") == 9
    fill(a, 2)
    p["entry-3"] = a.proof(9, 12, [("witness-c!", t[3] + 405), ("witness-a", t[3] + 400),
                                   ("witness-x", t[3] + 300), ("witness-b", t[3] + 410)])
    assert a.add(MESSAGES[4], "submitter") == 12
    p["entry-4"] = a.proof(12, 13, [("witness-c", t[4] + 10), ("witness-a", t[4] + 12), ("witness-b", t[4] + 50)])
    b.add(MESSAGES[0], "submitter")
    p["entry-0-log-b"] = b.proof(0, 1, [("witness-a", t[0] + 30), ("witness-b", t[0] + 35)])
    x.add(MESSAGES[0], "submitter")
    fill(x, 1)
    p["entry-0-log-x"] = x.proof(0, 2, [("witness-a", t[0] + 20), ("witness-b", t[0] + 25)])
    return p


# --- Cases --------------------------------------------------------------------------------------------------------

def edit(text: str, old: str, new: str) -> str:
    assert old in text, (old, text)
    return text.replace(old, new, 1)


def line_of(text: str, key: str) -> str:
    return next(line for line in text.split("\n") if line.startswith(key + "="))


def lines_of(text: str, key: str) -> list[str]:
    return [line for line in text.split("\n") if line.startswith(key + "=")]


def flip(text: str, at: int) -> str:
    return text[:at] + ("0" if text[at] != "0" else "1") + text[at + 1:]


def swap(text: str, one: str, other: str) -> str:
    return edit(edit(edit(text, one, "\0"), other, one), "\0", other)


def cases(proofs: dict[str, str]) -> list[dict]:
    t = TIMES
    out: list[dict] = []

    def ok(name: str, proof: str, entry: int, time: int | None, witnesses: list[tuple[str, int]],
           policy: str = "sdpp-test", note: str = "") -> None:
        out.append({"name": name, "note": note, "proof": proof, "message_hex": MESSAGES[entry].hex(),
                    "submitter": "submitter", "policy": policy,
                    "expect": {"valid": True, "time": time, "witnesses": [list(w) for w in witnesses]}})

    def bad(name: str, proof: str, code: str, entry: int = 0, policy: str = "sdpp-test",
            submitter: str = "submitter", note: str = "", sigsum_go_accepts: bool = False) -> None:
        case = {"name": name, "note": note, "proof": proof, "message_hex": MESSAGES[entry].hex(),
                "submitter": submitter, "policy": policy, "expect": {"valid": False, "error": code}}
        if sigsum_go_accepts:
            case["sigsum_go_accepts"] = True
        out.append(case)

    ok("entry-0", proofs["entry-0"], 0, t[0] + 25,
       [("witness-a", t[0] + 20), ("witness-b", t[0] + 25), ("witness-c", t[0] + 60)],
       note="Leaf 2 of a tree of 3; the second cosignature meets the 2-of-3 quorum.")
    ok("entry-1", proofs["entry-1"], 1, t[1] + 40, [("witness-a", t[1] + 20), ("witness-c", t[1] + 40)],
       note="Leaf 4 of 5, the last leaf; witness-b did not cosign.")
    ok("entry-2", proofs["entry-2"], 2, t[2] + 30,
       [("witness-b", t[2] + 15), ("witness-a", t[2] + 30), ("witness-c", t[2] + 90)],
       note="Leaf 8 of 9; the cosignatures are not in time order.")
    ok("entry-3", proofs["entry-3"], 3, t[3] + 410, [("witness-a", t[3] + 400), ("witness-b", t[3] + 410)],
       note="Leaf 9 of a later tree head of 12. The cosignature of witness-c does not verify and witness-x is not "
            "in the policy: both are ignored, and witness-a and witness-b meet the quorum.")
    ok("entry-4", proofs["entry-4"], 4, t[4] + 12,
       [("witness-c", t[4] + 10), ("witness-a", t[4] + 12), ("witness-b", t[4] + 50)], note="Leaf 12 of 13.")
    ok("entry-0-log-b", proofs["entry-0-log-b"], 0, t[0] + 35, [("witness-a", t[0] + 30), ("witness-b", t[0] + 35)],
       note="The only leaf of a tree of 1 in the policy's second log: no inclusion part, and the leaf hash is the "
            "root hash.")
    ok("entry-1-version-1", proofs["entry-1-version-1"], 1, t[1] + 40,
       [("witness-a", t[1] + 20), ("witness-c", t[1] + 40)],
       note="A version 1 proof, whose leaf line starts with two octets of the checksum; they are not checked.")
    upper = "\n".join(line.split("=", 1)[0] + "=" + line.split("=", 1)[1].upper() if "=" in line else line
                      for line in proofs["entry-2"].split("\n"))
    ok("uppercase-hex", upper, 2, t[2] + 30,
       [("witness-b", t[2] + 15), ("witness-a", t[2] + 30), ("witness-c", t[2] + 90)],
       note="entry-2 with every hexadecimal value in upper case.")
    ok("nested-entry-2", proofs["entry-2"], 2, t[2] + 30,
       [("witness-b", t[2] + 15), ("witness-a", t[2] + 30), ("witness-c", t[2] + 90)], policy="sdpp-test-nested",
       note="Both of witness-a and witness-b, or witness-c: the pair is complete at the later of their times.")
    ok("nested-entry-4", proofs["entry-4"], 4, t[4] + 10,
       [("witness-c", t[4] + 10), ("witness-a", t[4] + 12), ("witness-b", t[4] + 50)], policy="sdpp-test-nested",
       note="witness-c alone meets the quorum.")
    ok("nested-entry-1", proofs["entry-1"], 1, t[1] + 40, [("witness-a", t[1] + 20), ("witness-c", t[1] + 40)],
       policy="sdpp-test-nested", note="The pair is incomplete; witness-c meets the quorum.")
    ok("witness-quorum", proofs["entry-2"], 2, t[2] + 15, [("witness-b", t[2] + 15)], policy="sdpp-test-witness-b",
       note="The policy's quorum is the witness itself; the other cosignatures are not of the policy's witnesses.")
    ok("quorum-none", proofs["entry-0"], 0, None, [], policy="sdpp-test-none",
       note="A policy that needs no cosignature and names no witness: the proof verifies, without a time.")

    e0, e2, e3, e4 = (proofs[f"entry-{i}"] for i in (0, 2, 3, 4))
    leaf = line_of(e0, "leaf")
    bad("wrong-message", e0, "leaf-signature", entry=1, note="entry-0 checked against the log message of entry #1.")
    bad("tampered-leaf-signature", edit(e0, leaf, flip(leaf, len(leaf) - 6)), "leaf-signature")
    bad("other-submitter", e0, "unknown-submitter", submitter="other-submitter",
        note="submitter.pub holds a different key than the one that signed the leaf.")
    bad("unknown-log", proofs["entry-0-log-x"], "unknown-log", note="A consistent proof of a log not in the policy.")
    root = line_of(e0, "root_hash")
    bad("tampered-root", edit(e0, root, flip(root, len(root) - 1)), "log-signature")
    signature = line_of(e0, "signature")
    bad("tampered-tree-signature", edit(e0, signature, flip(signature, 20)), "log-signature")
    bad("one-cosignature", proofs["entry-0-one-cosignature"], "quorum")
    bad("failed-cosignature", proofs["entry-0-failed-cosignature"], "quorum",
        note="The cosignature of witness-b does not verify, so one of the two needed remains.")
    bad("unknown-witness", proofs["entry-0-unknown-witness"], "quorum", note="witness-x is not in the policy.")
    bad("quorum-witness-missing", proofs["entry-1"], "quorum", entry=1, policy="sdpp-test-witness-b",
        note="The policy's quorum is witness-b, which did not cosign.")
    n0, n3, n4 = lines_of(e0, "node_hash"), lines_of(e3, "node_hash"), lines_of(e4, "node_hash")
    assert (len(n0), len(n3), len(n4)) == (1, 3, 2)
    bad("tampered-node-hash", edit(e0, n0[0], flip(n0[0], 30)), "inclusion")
    bad("index-out-of-range", edit(e0, "leaf_index=2\n", "leaf_index=3\n"), "inclusion")
    bad("wrong-index", edit(e2, "leaf_index=8\n", "leaf_index=7\n"), "inclusion", entry=2,
        note="Index 7 of 9 needs a path of 4 hashes, not 1.")
    bad("wrong-index-same-length", edit(e3, "leaf_index=9\n", "leaf_index=8\n"), "inclusion", entry=3,
        note="Index 8 of 12 needs a path of 3 hashes too, but the root differs.")
    bad("extra-node-hash", e0 + n0[0] + "\n", "inclusion")
    bad("missing-node-hash", edit(e4, n4[1] + "\n", ""), "inclusion", entry=4)
    bad("swapped-node-hashes", swap(e3, n3[0], n3[1]), "inclusion", entry=3)

    def malformed(name: str, proof: str, note: str = "", sigsum_go_accepts: bool = False) -> None:
        bad(name, proof, "malformed", note=note, sigsum_go_accepts=sigsum_go_accepts)

    v1 = proofs["entry-1-version-1"]
    log = line_of(e0, "log")
    cosignatures = lines_of(e0, "cosignature")
    malformed("empty", "")
    malformed("version-3", edit(e0, "version=2\n", "version=3\n"))
    malformed("version-leading-zero", edit(e0, "version=2\n", "version=02\n"))
    malformed("missing-version", edit(e0, "version=2\n", ""))
    malformed("no-final-lf", e0[:-1])
    malformed("crlf", e0.replace("\n", "\r\n"))
    malformed("blank-line-at-end", e0 + "\n")
    malformed("missing-log", edit(e0, log + "\n", ""))
    malformed("short-key-hash", edit(e0, log, log[:-2]))
    malformed("v2-leaf-three-values", edit(e0, "leaf=", "leaf=0000 "))
    malformed("v1-leaf-two-values", edit(e0, "version=2\n", "version=1\n"))
    malformed("v1-short-checksum-3-octets", edit(v1, "leaf=", "leaf=00"), note="The short checksum is 2 octets.")
    malformed("double-space", edit(e0, leaf, leaf.replace(" ", "  ")))
    malformed("no-blank-line-after-leaf", edit(e0, leaf + "\n\n", leaf + "\n"))
    malformed("non-hex", edit(e0, root, root[:-1] + "g"))
    malformed("size-0", edit(e0, "size=3\n", "size=0\n"))
    malformed("size-plus-sign", edit(e0, "size=3\n", "size=+3\n"))
    malformed("size-leading-zero", edit(e0, "size=3\n", "size=03\n"))
    malformed("size-2^63", edit(e0, "size=3\n", "size=9223372036854775808\n"))
    malformed("duplicate-cosignature", edit(e0, cosignatures[0] + "\n", (cosignatures[0] + "\n") * 2))
    malformed("cosignature-time-leading-zero", edit(e0, cosignatures[0], cosignatures[0].replace(" ", " 0", 1)))
    malformed("cosignature-missing-time",
              edit(e0, cosignatures[0], cosignatures[0].split(" ")[0] + " " + cosignatures[0].split(" ")[2]))
    malformed("missing-inclusion", e0.split("\n\nleaf_index=")[0] + "\n", note="A tree of 3 without the inclusion part.")
    malformed("size-1-with-blank-line", proofs["entry-0-log-b"] + "\n",
              note="A proof in a tree of 1 ends right after the cosignatures.")
    malformed("no-node-hash", e0.split("node_hash=")[0])
    malformed("leaf-index-leading-zero", edit(e0, "leaf_index=2\n", "leaf_index=02\n"))
    malformed("garbage-after-path", e0 + "size=3\n")
    malformed("blank-line-in-path", edit(e3, n3[0] + "\n", n3[0] + "\n\n"))
    malformed("too-many-node-hashes", e0 + (n0[0] + "\n") * 63, note="64 node hashes; at most 63 are read.")
    malformed("cosignature-time-overflow", proofs["entry-0-time-overflow"], sigsum_go_accepts=True,
              note="A cosignature time after 9999-12-31T23:59:59Z (253402300799). SDPP verifiers reject it; "
                   "sigsum-go reads times up to 2^63-1.")
    return out


def submitter_cases() -> list[dict]:
    key, other = ssh_line("submitter"), ssh_line("other-submitter")
    kh, okh = key_hash("submitter").hex(), key_hash("other-submitter").hex()
    blob = key.split(" ")[1]
    raw = base64.b64decode(blob)
    out: list[dict] = []

    def ok(name: str, text: str, keys: list[str], policy: str | None) -> None:
        out.append({"name": name, "text": text, "expect": {"valid": True, "key_hashes_hex": keys, "policy": policy}})

    def bad(name: str, text: str) -> None:
        out.append({"name": name, "text": text, "expect": {"valid": False}})

    def with_blob(new: bytes | str) -> str:
        return key.replace(blob, new if isinstance(new, str) else base64.b64encode(new).decode()) + "\n"

    ok("sigsum-key", SUBMITTERS["submitter"], [kh], None)
    ok("no-comment-no-lf", key, [kh], None)
    ok("policy", ssh_line("submitter", "sdpp test submitter", "sdpp-test") + "\n", [kh], "sdpp-test")
    ok("comments-blank-lines-crlf", f"# the submitter key\r\n\r\n{key}\t a comment\r\n", [kh], None)
    ok("leading-whitespace", f"\t {key}\n", [kh], None)
    ok("two-keys", f"{ssh_line('submitter', policy='sdpp-test')}\n{ssh_line('other-submitter', policy='sdpp-test')}\n",
       [kh, okh], "sdpp-test")
    ok("policy-name-characters", ssh_line("submitter", policy="a_b$c") + "\n", [kh], "a_b$c")
    bad("empty", "")
    bad("only-comments", "# no key\n\n")
    bad("blank-line-with-space", f" \n{key}\n")
    bad("indented-comment", f"  # the submitter key\n{key}\n")
    bad("ssh-rsa", key.replace("ssh-ed25519 ", "ssh-rsa ") + "\n")
    bad("missing-blob", "ssh-ed25519\n")
    ok("carriage-return-in-blob", with_blob(blob[:20] + "\r" + blob[20:]), [kh], None)
    bad("bad-base64", with_blob(blob[:-1] + "!"))
    bad("extra-padding", with_blob(blob + "="))
    bad("truncated-blob", with_blob(raw[:-1]))
    bad("trailing-blob-octet", with_blob(raw + b"\0"))
    bad("wrong-blob-type", with_blob(b"\0\0\0\x0bssh-ed448\0\0" + raw[15:]))
    bad("policy-unquoted", key.replace("ssh-ed25519", "sigsum-policy=sdpp-test ssh-ed25519") + "\n")
    bad("policy-single-quotes", key.replace("ssh-ed25519", "sigsum-policy='sdpp-test' ssh-ed25519") + "\n")
    bad("policy-empty", key.replace("ssh-ed25519", 'sigsum-policy="" ssh-ed25519') + "\n")
    bad("policy-backslash", key.replace("ssh-ed25519", 'sigsum-policy="a\\b" ssh-ed25519') + "\n")
    bad("policy-inner-quote", key.replace("ssh-ed25519", 'sigsum-policy="a"b" ssh-ed25519') + "\n")
    bad("policy-twice", ssh_line("submitter", policy="a").replace("ssh-ed25519", 'sigsum-policy="b" ssh-ed25519') + "\n")
    bad("policy-only", 'sigsum-policy="sdpp-test" ssh-ed25519\n')
    bad("conflicting-policies", f"{ssh_line('submitter', policy='a')}\n{ssh_line('other-submitter', policy='b')}\n")
    bad("policy-on-one-key", f"{ssh_line('submitter', policy='a')}\n{other}\n")
    bad("duplicate-key", f"{key}\n{key} again\n")
    return out


def policy_cases() -> list[dict]:
    log, w, w2, w3 = (PUBLIC[name].hex() for name in ("log-a", "witness-a", "witness-b", "witness-c"))
    base = [f"log {log}", f"witness a {w}", f"witness b {w2}"]
    out: list[dict] = []

    def ok(name: str, text: list[str] | str) -> None:
        out.append({"name": name, "text": text if isinstance(text, str) else "\n".join(text) + "\n",
                    "expect": {"valid": True}})

    def bad(name: str, text: list[str] | str) -> None:
        out.append({"name": name, "text": text if isinstance(text, str) else "\n".join(text) + "\n",
                    "expect": {"valid": False}})

    ok("witness-quorum", [*base, "quorum a"])
    ok("crlf-tabs-comments", f"# comment\r\nlog\t{log}  https://log.invalid\r\n\twitness a\t{w}\r\n"
                             "  # indented comment\r\n\r\nquorum a\r\n")
    ok("group-any-all", [*base, "group g any a b", "group h all g", "quorum h"])
    ok("threshold-sign-and-zero", [*base, "group g +02 a b", "quorum g"])
    ok("no-logs", ["quorum none"])
    ok("no-final-lf", f"log {log}\nquorum none")
    ok("utf8-name", [f"log {log}", f"witness t\u00e9moin {w}", "quorum t\u00e9moin"])
    bad("empty", "")
    bad("no-quorum", base)
    bad("quorum-twice", [*base, "quorum a", "quorum b"])
    bad("undefined-quorum", [*base, "quorum c"])
    bad("trailing-comment", [*base, "quorum a # the quorum"])
    bad("unknown-keyword", [*base, "monitor x", "quorum a"])
    bad("duplicate-log", [*base, f"log {log}", "quorum a"])
    bad("duplicate-witness-key", [*base, f"witness c {w}", "quorum a"])
    bad("duplicate-name", [*base, f"witness a {w3}", "quorum a"])
    bad("group-name-taken", [*base, "group a 1 b", "quorum a"])
    bad("threshold-0", [*base, "group g 0 a b", "quorum g"])
    bad("threshold-too-big", [*base, "group g 3 a b", "quorum g"])
    bad("threshold-word", [*base, "group g two a b", "quorum g"])
    bad("group-without-members", [*base, "group g any", "quorum g"])
    bad("undefined-member", [*base, "group g 1 a c", "quorum g"])
    bad("member-twice", [*base, "group g 1 a b", "group h 1 a", "quorum h"])
    bad("none-as-member", [*base, "group g 1 a none", "quorum g"])
    bad("short-key", [f"log {log[:-2]}", "quorum none"])
    bad("witness-without-key", [f"log {log}", "witness a", "quorum none"])
    bad("log-extra-argument", [f"log {log} https://log.invalid extra", "quorum none"])
    bad("control-character", [f"log {log}", "quorum none\x01"])
    bad("carriage-return-inside-line", [f"log {log}\rx", "quorum none"])
    return out


def builtin_section() -> dict:
    """The key hashes of the logs and witnesses of each builtin policy, read from the policy files."""
    out = {}
    for path in sorted(BUILTIN.glob("*.builtin-policy")):
        logs, witnesses = [], []
        for line in path.read_text("utf-8").splitlines():
            fields = line.split()
            if fields[:1] == ["log"]:
                logs.append(sha256(bytes.fromhex(fields[1])).hex())
            elif fields[:1] == ["witness"]:
                witnesses.append([fields[1], sha256(bytes.fromhex(fields[2])).hex()])
        out[path.name.removesuffix(".builtin-policy")] = {"sha256_hex": sha256(path.read_bytes()).hex(),
                                                          "log_key_hashes_hex": logs, "witnesses": witnesses}
    return out


# --- Cross-check with sigsum-verify -------------------------------------------------------------------------------

def sigsum_verify(tool: str, proof_cases: list[dict], submitter_tests: list[dict], policy_tests: list[dict],
                  entry0: str) -> None:
    """Runs sigsum-verify on every case: proofs with -p (the policy file), submitter.pub texts without a policy
    option (so that the sigsum-policy options are read and must agree), and policy texts with -p."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, text in POLICIES.items():
            (folder / f"{name}.policy").write_bytes(text.encode())
        for name, text in SUBMITTERS.items():
            (folder / f"{name}.pub").write_bytes(text.encode())

        def run(pub: Path, policy: Path | None, proof: str, message: bytes) -> tuple[bool, str]:
            (folder / "case.proof").write_bytes(proof.encode())
            args = [tool, "--raw-hash", "-k", str(pub)] + (["-p", str(policy)] if policy else [])
            done = subprocess.run(args + [str(folder / "case.proof")], input=message, capture_output=True)
            return done.returncode == 0, done.stderr.decode(errors="replace")

        reasons = [("Invalid proof:", "malformed"), ("leaf key hash not known", "unknown-submitter"),
                   ("invalid leaf signature", "leaf-signature"), ("unknown log", "unknown-log"),
                   ("invalid log signature", "log-signature"), ("not enough cosignatures", "quorum"),
                   ("proof input is malformed", "inclusion"), ("invalid proof: root mismatch", "inclusion")]
        for case in proof_cases:
            accepted, err = run(folder / f"{case['submitter']}.pub", folder / f"{case['policy']}.policy",
                                case["proof"], bytes.fromhex(case["message_hex"]))
            assert accepted == (case["expect"]["valid"] or case.get("sigsum_go_accepts", False)), (case["name"], err)
            if not accepted:
                code = next(code for text, code in reasons if text in err)
                assert code == case["expect"]["error"], (case["name"], err)
        for case in submitter_tests:
            (folder / "case.pub").write_bytes(case["text"].encode())
            _, err = run(folder / "case.pub", None, entry0, MESSAGES[0])
            assert ('parse "' not in err) == case["expect"]["valid"], (case["name"], err)
        for case in policy_tests:
            (folder / "case.policy").write_bytes(case["text"].encode())
            _, err = run(folder / "submitter.pub", folder / "case.policy", entry0, MESSAGES[0])
            assert ("failed to parse policy file" not in err) == case["expect"]["valid"], (case["name"], err)
    print(f"sigsum-verify agrees on {len(proof_cases)} proof, {len(submitter_tests)} submitter.pub and "
          f"{len(policy_tests)} policy cases")


SECTIONS = {
    "keys": "Test Ed25519 keys by name: seed_hex is the RFC 8032 private key, public_key_hex its public key and "
            "key_hash_hex SHA-256 of the public key (the key hash in proofs).",
    "policies": "Test trust policies by name, in the Sigsum policy file format.",
    "submitters": "submitter.pub files by name: submitter holds the key that signed the history's leaves; "
                  "other-submitter holds another key.",
    "history": "The history whose entries were logged: its path (relative to the repository root), its domain and "
               "the log message of each entry (SHA-256 of the entry line, without its LF).",
    "cases": "Proofs to check with the 32-octet message message_hex, the submitter.pub file named by submitter and "
             "the policy named by policy. A valid proof gives expect.time, the earliest cosignature time at which "
             "the verified cosignatures of the policy's witnesses meet its quorum (null when the quorum needs none), "
             "and expect.witnesses, each policy witness whose cosignature verifies with its time, by time and then "
             "name. An invalid proof fails with expect.error: malformed (the proof cannot be read), "
             "unknown-submitter, leaf-signature, unknown-log, log-signature, quorum or inclusion, the first check "
             "that fails in that order. sigsum_go_accepts marks a proof that sigsum-go accepts.",
    "submitter_cases": "submitter.pub texts. A valid one gives key_hashes_hex, in file order, and policy, the name "
                       "in its sigsum-policy options or null.",
    "policy_cases": "Policy texts that are, or are not, valid policies.",
    "builtin_policies": "The builtin policies of sigsum-go v1.0.0 (BSD-2-Clause, Copyright (c) 2021, The Sigsum "
                        "Project Authors), by name: SHA-256 of the file, and the key hashes of its logs and "
                        "witnesses, to check an embedded copy.",
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--sigsum-verify", default=os.environ.get("SIGSUM_VERIFY"), metavar="PATH")
    args = parser.parse_args()
    proofs = build()
    proof_cases, submitter_tests, policy_tests = cases(proofs), submitter_cases(), policy_cases()
    for group in (proof_cases, submitter_tests, policy_tests):
        names = [case["name"] for case in group]
        assert len(names) == len(set(names)), names
    if args.sigsum_verify:
        sigsum_verify(args.sigsum_verify, proof_cases, submitter_tests, policy_tests, proofs["entry-0"])
    data = {
        "protocol": "draft-lavista-sdpp-00",
        "description": "Sigsum proof vectors for the optional key history: version 1 and 2 proofs of the entries of "
                       f"{HISTORY} in test logs, submitter.pub files and trust policies. Generated by "
                       "python/tools/sigsum_vectors.py; Ed25519 signatures are deterministic, so regenerating gives "
                       "the same file. sigsum-verify from sigsum-go v1.0.0 agrees with every case, except where "
                       "sigsum_go_accepts says otherwise.",
        "caveat": "TEST MATERIAL ONLY. The seeds in this file are public, and these logs and witnesses do not exist. "
                  "Never trust these keys.",
        "sections": SECTIONS,
        "keys": {name: {"seed_hex": SEEDS[name].hex(), "public_key_hex": PUBLIC[name].hex(),
                        "key_hash_hex": key_hash(name).hex()} for name in NAMES},
        "policies": POLICIES,
        "submitters": SUBMITTERS,
        "history": {"path": HISTORY, "domain": "example.org", "log_messages_hex": [m.hex() for m in MESSAGES]},
        "cases": proof_cases,
        "submitter_cases": submitter_tests,
        "policy_cases": policy_tests,
        "builtin_policies": builtin_section(),
    }
    assert list(SECTIONS) == [name for name in data if name in SECTIONS]
    text = json.dumps(data, indent=2, ensure_ascii=True) + "\n"
    OUT.write_bytes(text.encode("ascii"))
    print(f"Wrote {OUT.relative_to(ROOT).as_posix()} ({len(text)} octets): {len(proof_cases)} proof cases, "
          f"{len(submitter_tests)} submitter.pub cases and {len(policy_tests)} policy cases")


if __name__ == "__main__":
    main()
