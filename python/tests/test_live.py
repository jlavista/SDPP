"""Live checks (API.md "Conformance" item 8) against sdpp.net and the default timestamp authorities. Opt-in: set
SDPP_LIVE=1. They need network access and the published `pq1` key record; default test runs never use the network."""

from __future__ import annotations

import os

import httpx
import pytest

import sdpp
from sdpp import core, tsa

pytestmark = pytest.mark.skipif(os.environ.get("SDPP_LIVE") != "1", reason="live network test; set SDPP_LIVE=1")

DOMAIN, SELECTOR = "sdpp.net", "pq1"
EXAMPLE = "https://sdpp.net/examples/dispatch.txt"


def download(url: str) -> bytes:
    response = httpx.get(url, timeout=20)
    response.raise_for_status()
    return response.content


def test_published_key_record_and_https_line():
    answer = sdpp.lookup_key(DOMAIN, SELECTOR)
    candidates = [value for value in answer.txt if value == "v=SDPP1" or value.startswith("v=SDPP1;")]
    assert len(candidates) == 1 and candidates[0].startswith("v=SDPP1; a=mldsa87; ph=")
    ph = core.publication_ph(candidates[0])
    body = sdpp.fetch_https_key(DOMAIN, SELECTOR, ph)
    core.confirm_https_key(body, DOMAIN, SELECTOR, "mldsa87", ph, candidates[0])


def test_published_example_verifies_with_dns_and_https():
    report = sdpp.verify(download(EXAMPLE), sidecar=download(EXAMPLE + ".sdpp"), tsa_roots="public")
    assert report.records and all(r.status == sdpp.VERIFIED_DNSSEC for r in report.records)
    assert any((r.domain, r.selector, r.algorithm) == (DOMAIN, SELECTOR, "mldsa87") for r in report.records)


def test_default_timestamp_authorities_issue_tokens_that_validate_with_the_public_roots():
    sidecar = sdpp.sign_detached(b"SDPP live timestamp check\n", "example.org", "key1", sdpp.generate_key())
    signature = sdpp.parse_record(sdpp.parse_sidecar(sidecar)[0]).signature
    query = sdpp.timestamp_request(sidecar)
    url, stamped = tsa.Client().fetch(query, lambda reply: sdpp.timestamp_attach(sidecar, query, reply, "public"))
    assert url in sdpp.DEFAULT_TSA_URLS
    token = sdpp.parse_record(sdpp.parse_sidecar(stamped)[0]).timestamp_tokens[0]
    proof = sdpp.verify_timestamp(core.decode64(token), signature, "public")
    assert proof.authority and proof.not_after > proof.time
