"""Sigsum proofs of key history entries (sdpp/sigsum.py) against fixtures/sdpp-sigsum-vectors-00.json, written by
python/tools/sigsum_vectors.py, which checks every case with sigsum-verify from sigsum-go v1.0.0."""

import hashlib
import json

import pytest

from sdpp import keyhistory, sigsum
from support import FIXTURES, ROOT

VECTORS = json.loads((FIXTURES / "sdpp-sigsum-vectors-00.json").read_text("utf-8"))
SUBMITTERS, POLICIES = VECTORS["submitters"], VECTORS["policies"]
MESSAGES = [bytes.fromhex(message) for message in VECTORS["history"]["log_messages_hex"]]
CASES = {case["name"]: case for case in VECTORS["cases"]}


def cases(items: list[dict]):
    return pytest.mark.parametrize("case", items, ids=[item["name"] for item in items])


def test_log_messages_are_the_sha256_of_each_entry_line():
    lines = (ROOT / VECTORS["history"]["path"]).read_text("ascii").split("\n")[:-1]
    assert [keyhistory.history_log_message(line) for line in lines] == MESSAGES


@cases(VECTORS["cases"])
def test_proofs(case):
    keys = sigsum.parse_submitter_keys(SUBMITTERS[case["submitter"]]).keys
    policy = sigsum.parse_policy(POLICIES[case["policy"]])
    message, expect = bytes.fromhex(case["message_hex"]), case["expect"]
    if expect["valid"]:
        result = sigsum.verify_proof(case["proof"], message, keys, policy)
        assert (result.time, [list(w) for w in result.witnesses]) == (expect["time"], expect["witnesses"])
    else:
        with pytest.raises(sigsum.SigsumError) as caught:
            sigsum.verify_proof(case["proof"], message, keys, policy)
        assert caught.value.code == expect["error"]


@cases(VECTORS["submitter_cases"])
def test_submitter_files(case):
    expect = case["expect"]
    if expect["valid"]:
        parsed = sigsum.parse_submitter_keys(case["text"])
        assert ([h.hex() for h in parsed.keys], parsed.policy) == (expect["key_hashes_hex"], expect["policy"])
    else:
        with pytest.raises(sigsum.SigsumError):
            sigsum.parse_submitter_keys(case["text"])


@cases(VECTORS["policy_cases"])
def test_policies(case):
    if case["expect"]["valid"]:
        sigsum.parse_policy(case["text"])
    else:
        with pytest.raises(sigsum.SigsumError):
            sigsum.parse_policy(case["text"])


def test_builtin_policies_are_the_files_of_sigsum_go():
    builtin = sigsum.builtin_policies()
    assert list(builtin) == list(VECTORS["builtin_policies"]) and sigsum.DEFAULT_POLICY in builtin
    for name, expect in VECTORS["builtin_policies"].items():
        policy = sigsum.named_policy(name)
        assert hashlib.sha256(builtin[name]).hexdigest() == expect["sha256_hex"]
        assert [h.hex() for h in policy.logs] == expect["log_key_hashes_hex"]
        assert [[witness, h.hex()] for h, (witness, _) in policy.witnesses.items()] == expect["witnesses"]
    assert sigsum.named_policy("Sigsum-Generic-2025-1") is None and sigsum.named_policy("../sdpp-test") is None


def serve(files: dict[str, str]):
    fetched = []

    def fetch(name: str) -> bytes:
        fetched.append(name)
        if name not in files:
            raise LookupError(f"{name} not found")
        return files[name].encode()
    return fetch, fetched


def test_check_log_reports_each_entry_or_why_none_was_checked():
    messages = dict(enumerate(MESSAGES[:3]))
    pub = 'sigsum-policy="sdpp-test" ' + SUBMITTERS["submitter"]
    fetch, fetched = serve({"submitter.pub": pub, "0.proof": CASES["entry-0"]["proof"],
                            "1.proof": CASES["entry-2"]["proof"]})
    check = sigsum.check_log(messages, fetch, policies=POLICIES)
    expect = CASES["entry-0"]["expect"]
    assert fetched == ["submitter.pub", "0.proof", "1.proof", "2.proof"]
    assert check == sigsum.LogCheck("checked", "sdpp-test", {
        0: sigsum.LogEntry(0, "verified", expect["time"], tuple(map(tuple, expect["witnesses"]))),
        1: sigsum.LogEntry(1, "invalid", reason="The leaf signature does not verify for this entry"),
        2: sigsum.LogEntry(2, "missing", reason="2.proof not found")})

    fetch, fetched = serve({})
    assert sigsum.check_log(messages, fetch) == sigsum.LogCheck("unavailable", None, reason="submitter.pub not found")
    check = sigsum.check_log(messages, serve({"submitter.pub": "ssh-rsa AAAA\n"})[0])
    assert (check.status, check.policy, check.entries) == ("invalid", None, {}) and check.reason
    fetch, fetched = serve({"submitter.pub": 'sigsum-policy="sdpp-nope" ' + SUBMITTERS["submitter"]})
    assert sigsum.check_log(messages, fetch, policies=POLICIES) == sigsum.LogCheck(
        "unknown-policy", "sdpp-nope", reason="unknown Sigsum policy 'sdpp-nope'")
    assert fetched == ["submitter.pub"]
    check = sigsum.check_log(messages, serve({"submitter.pub": pub})[0], policies={"sdpp-test": "log zz\n"})
    assert (check.status, check.policy) == ("unknown-policy", "sdpp-test")
    assert check.reason.startswith("the Sigsum policy sdpp-test is invalid: ")

    # Without a sigsum-policy option, submitter.pub means sigsum-generic-2025-1, which does not trust the test log.
    fetch, _ = serve({"submitter.pub": SUBMITTERS["submitter"], "0.proof": CASES["entry-0"]["proof"]})
    assert sigsum.check_log({0: MESSAGES[0]}, fetch) == sigsum.LogCheck("checked", sigsum.DEFAULT_POLICY, {
        0: sigsum.LogEntry(0, "invalid", reason="The proof is from a log that the policy does not trust")})
