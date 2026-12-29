from contextlib import nullcontext
import gzip
import json
from pathlib import Path
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import sdpp
from sdpp import cli, core, doh, witness, witness_publish
from support import DOMAIN, KEY87, TXT, pq_fixture, samples

F = pq_fixture("sdpp-witness-cases-03.json")
LINE = TXT["key1._sdpp.example.org"]
PH = sdpp.key_fingerprint(KEY87)
URL = sdpp.https_key_url(DOMAIN, "key1", PH)
LABELED = sdpp.https_key_file(KEY87, DOMAIN, "key1")
TARGET = witness.Target(DOMAIN, "key1", LINE, PH)


def test_gzip_only_for_exact_archive_replays(monkeypatch):
    raw = LABELED.encode()
    zipped = gzip.compress(raw)
    at = F["captures"]["old"]["at"]

    def fetch(body, *, encoding="gzip", status=200, mime="application/json; charset=utf-8", date=None, stamp=at):
        headers = {"Content-Encoding": encoding, "Content-Type": mime}
        if date:
            headers["Memento-Datetime"] = date
        response = httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))
        monkeypatch.setattr(httpx, "stream", lambda *a, **kw: nullcontext(response))
        return witness._get("ia", "https://web.archive.org/test", 4096, time.monotonic() + 4, stamp)

    assert fetch(zipped) == fetch(raw, encoding="identity") == raw
    assert fetch(gzip.compress(b"x" * 4096)) == b"x" * 4096
    # Grow the gzip comment without changing either the decoded body or its checksum.
    def padded(size):
        return zipped[:3] + b"\x10" + zipped[4:10] + b"x" * (size - len(zipped) - 1) + b"\0" + zipped[10:]

    assert fetch(padded(8192)) == raw
    for bad in (padded(8193), gzip.compress(b"x" * 4097), gzip.compress(b"x" * 1_000_000),
                zipped[:-1], zipped[:-8] + bytes(8), zipped + b"!", zipped + gzip.compress(b""), raw, b""):
        with pytest.raises(sdpp.DiscoveryError):
            fetch(bad)
    for kwargs in ({"stamp": None}, {"status": 404}, {"mime": "text/plain"}, {"encoding": "gzip, gzip"},
                   {"encoding": "br"}, {"date": "Sun, 22 Nov 2026 00:00:00 GMT"}):
        with pytest.raises(sdpp.DiscoveryError):
            fetch(zipped, **kwargs)


@pytest.mark.parametrize("case", F["cases"], ids=lambda c: c["id"])
def test_timeline(case):
    assert (TARGET.url, LINE, LABELED) == (F["url"], F["record"], F["https_record"] + "\n")
    groups = {}
    for name in case["captures"]:
        c = F["captures"][name]
        obs = witness.observation(TARGET, c["url"], c["status"], c["at"],
                                  c["body"].encode(), "", F["now"])
        if obs:
            groups.setdefault(c["id"], []).append(obs)
    result = witness.assess(tuple(witness.Witness(i, tuple(rows)) for i, rows in groups.items()),
                            F["now"], case["minWitnesses"])
    assert result.on_record_since == case["onRecordSince"] and result.recent is case["recent"]
    assert (result.conflict is not None) == (case["expected"] == "Unable to verify")
    if "firstSeen" in case:
        assert case["firstSeen"] == result.first_seen


@pytest.mark.parametrize("case", F["pointers"])
def test_pointers(case):
    def sign():
        return sdpp.sign_detached(b"news", DOMAIN, "key1", KEY87, witness_pointers=case["values"])
    if not case["valid"]:
        with pytest.raises(core.FormatError):
            sign()
    else:
        sidecar = sign()
        assert sdpp.verify_offline(b"news", sidecar=sidecar)[0].valid
        assert list(core.parse(sidecar.decode().rstrip()).evidence) == [("wit", p) for p in case["values"]]


@pytest.mark.parametrize("case", F["dns"])
def test_discovery(case):
    replies = dict(zip(doh.RESOLVERS, case["answers"]))
    calls = []

    def lookup(owner, provider):
        r = replies[provider]
        if r == "timeout":
            raise TimeoutError
        line = {"revoked": "v=SDPP1; a=mldsa87; ph=", "changed": LINE + "; na=42"}.get(r, LINE)
        return core.Answer((line,), r if r in ("secure", "indeterminate") else "insecure")

    def get(i, url, *args):
        calls.append(url)
        raise core.DiscoveryError("offline test")

    report = sdpp.verify(b"news", sidecar=sdpp.sign_detached(b"news", DOMAIN, "key1", KEY87),
                         lookup_provider=lookup, witness_get=get)
    assert report.records[0].status == case["expected"]
    assert bool(calls) == case["witness"] and report.https_lookups == 0
    assert sdpp.is_verified(report) == case["expected"].startswith("Verified")


def test_profiles_and_conflict(monkeypatch):
    monkeypatch.setattr(witness.time, "time", lambda: F["now"])
    sidecar = sdpp.sign_detached(b"news", DOMAIN, "key1", KEY87, witness_pointers=("perma:AB12-CD34",))

    def get(i, url, *args):
        assert url.startswith(("https://web.archive.org/", "https://arquivo.pt/"))
        if "cdx?" in url:
            index = json.dumps(F["indexes"]["ia"]) if i == "ia" else F["indexes"][i]
            return index.replace(F["url"], URL).encode()
        assert url.endswith("id_/" + URL)
        return replay[i].encode()

    def verify(**kwargs):
        return sdpp.verify(b"news", sidecar=sidecar, lookup_provider=lambda n, r: core.Answer((LINE,), "insecure"),
                           witness_get=get, fetch_https_key=lambda *args: pytest.fail("publisher"), **kwargs)
    replay = {"ia": LABELED, "arquivo": LABELED}
    row = verify(min_witnesses=2).records[0]
    assert row.status == sdpp.VERIFIED_PUBLIC_RECORD and row.on_record_since == 1795219200 and row.recent is False
    assert not [text for _, text in cli._witness_rows(row) if text.startswith("WARNING")]
    # The age of the oldest copy changes only the warning, never the status.
    row = verify(threshold=40 * 86400).records[0]
    assert row.status == sdpp.VERIFIED_PUBLIC_RECORD and row.recent is True and "recent" in row.reason
    assert ("", "WARNING: the oldest matching copy is less than 40 days old; make sure you expect a new key") in cli._witness_rows(row)
    assert row.witnesses[-1].links == ("https://perma.cc/AB12-CD34",)
    replay["arquivo"] = F["captures"]["changed"]["body"]
    assert verify().records[0].status == sdpp.UNABLE_TO_VERIFY


@pytest.mark.parametrize("identifier", ["ia", "arquivo"])
def test_latest_index_window_keeps_newest_conflict(identifier):
    stamps = [f"20260101{i // 60:04}{i % 60:02}" for i in range(601)]
    replays = []

    def get(i, url, limit, deadline, at=None):
        if at is None:
            params = parse_qs(urlsplit(url).query)
            assert limit == 65536 and params["url"] == [URL]
            if i == "ia":
                assert params["limit"] == ["-9"]
                return json.dumps([["timestamp", "original", "statuscode", "digest"],
                                   *[[stamp, URL, "200", "-"] for stamp in stamps[-9:]]]).encode()
            assert params["sort"] == ["reverse"] and params["limit"] == ["9"]
            return b"\n".join(json.dumps({"timestamp": stamp, "url": URL, "status": 200}).encode()
                              for stamp in stamps[:-10:-1])
        replays.append(at)
        return (sdpp.https_revocation_file(DOMAIN, "key1") if stamps[-1] in url else LABELED).encode()

    report = witness.check(DOMAIN, "key1", LINE, ids=[identifier], now=F["now"], get=get)
    assert len(replays) == 8 and replays == sorted(replays, reverse=True)
    assert report.conflict == replays[0] and report.on_record_since is None
    assert "truncated" in report.witnesses[0].note
    big = witness.check(DOMAIN, "key1", LINE, ids=[identifier], get=lambda *_: b" " * 65537)
    assert "Oversized" in big.witnesses[0].note and not big.witnesses[0].observations


@pytest.mark.parametrize("case", pq_fixture("sdpp-cli-publication-01.json")["save"], ids=lambda c: c["id"])
def test_witness_save_cli_contract(case, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(doh, "agreement", lambda _: core.Answer((case["dns"],), "insecure",
                                                                ("cloudflare", "google", "quad9")))
    monkeypatch.setattr(doh, "fetch_https_key", lambda *args, **kwargs: case["body"].encode())
    monkeypatch.setattr(witness_publish, "_request", lambda *a, **kw: pytest.fail("unexpected submission"))
    args = ["witness", "save", "--domain", case["domain"], "--selector", case["selector"],
            "--witness", ",".join(case["ids"]), "--json"]
    for key in ("ph", "pointer"):
        if case[key] is not None:
            args.extend(["--" + key, case[key]])
    assert cli.main(args) == case["exit"]
    out, err = capsys.readouterr()
    assert (json.loads(out) if out else None) == case["json"]
    assert bool(err) == (case["exit"] == 2)


def test_save_and_append(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("PERMA_API_KEY", "fixture-only")
    monkeypatch.setattr(doh, "fetch_https_key", lambda d, s, ph, *, exact_url: LABELED.encode())
    monkeypatch.setattr(witness_publish, "_request", lambda *a, **kw: {"guid": "AB12-CD34", "url": kw["json"]["url"]})
    assert witness_publish.save(DOMAIN, "key1", LINE, ("perma",))[0]["status"] == "manual"
    result = witness_publish.save(DOMAIN, "key1", LINE, ("perma", "arquivo"), confirm=True)
    assert [r["status"] for r in result] == ["submitted", "manual"]
    assert "fixture-only" not in json.dumps(result)
    for name, data in [("news.sdpp", sdpp.sign_detached(b"news", DOMAIN, "key1", KEY87)),
                       ("image.png", sdpp.sign_embedded(samples()["png"], DOMAIN, "key1", KEY87))]:
        path = tmp_path / name
        path.write_bytes(data)
        assert cli.main(["evidence", "add-witness", str(path)]) == 0
        payload = path.read_bytes()
        if name.endswith(".png"):
            payload = sdpp.extract_embedded(payload).payload
        rec = core.parse(payload.decode().rstrip())
        assert rec.evidence == (("wit", "perma:AB12-CD34"),)
        assert core.check_signature(rec, "png" if name.endswith(".png") else "detached")


def test_wayback_checks_job_and_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("IA_ACCESS_KEY", "fixture")
    monkeypatch.setenv("IA_SECRET_KEY", "fixture")
    monkeypatch.setattr(doh, "fetch_https_key", lambda d, s, ph, *, exact_url: LABELED.encode())
    monkeypatch.setattr(witness_publish.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(witness_publish, "_request", lambda method, *a, **kw: {"job_id": "123"} if method == "POST"
                        else {"status": "success", "job_id": "123", "timestamp": "20261121000000", "original_url": URL})
    monkeypatch.setattr(witness, "_get", lambda *args: b"old")
    assert witness_publish.save(DOMAIN, "key1", LINE, ("ia",), confirm=True)[0]["status"] == "error"
    assert not witness_publish.stored(DOMAIN, "key1", PH)
    monkeypatch.setattr(witness, "_get", lambda *args: LABELED.encode())
    assert witness_publish.save(DOMAIN, "key1", LINE, ("ia",), confirm=True)[0]["status"] == "archived"
    assert witness_publish.stored(DOMAIN, "key1", PH) == ("ia:20261121000000",)


def test_pending_wayback_job_is_not_success(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("IA_ACCESS_KEY", "fixture")
    monkeypatch.setenv("IA_SECRET_KEY", "fixture")
    monkeypatch.setattr(doh, "agreement", lambda name: core.Answer((LINE,), "secure"))
    monkeypatch.setattr(doh, "fetch_https_key", lambda d, s, ph, *, exact_url: LABELED.encode())
    monkeypatch.setattr(witness_publish.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(witness_publish, "_request", lambda *args, **kw: {"job_id": "123", "status": "pending"})
    args = ["witness", "save", "--domain", DOMAIN, "--selector", "key1", "--witness", "ia", "--confirm", "--json"]
    assert cli.main(args) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["saves"][0]["status"] == "unconfirmed"
    assert result["saves"][0]["job"] == "123"
    assert not witness_publish.stored(DOMAIN, "key1", PH)
