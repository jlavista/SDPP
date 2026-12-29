"""Publisher-only witness requests and local, per-key public locator storage."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import time

import httpx

from . import api, core, doh, witness


def _location(url, selector, ph):
    scope = f"{url}\n{selector}\n{ph}"
    return Path.home() / ".sdpp" / "witnesses" / (hashlib.sha256(scope.encode("ascii")).hexdigest() + ".json")


def stored(domain, selector, ph):
    url = doh.https_key_url(domain, selector, ph)
    path = _location(url, selector, ph)
    if not path.exists():
        return ()
    with path.open("rb") as file:
        data = file.read(4097)
    if len(data) > 4096:
        raise ValueError("Witness locator file too large")
    doc = json.loads(data)
    if (not isinstance(doc, dict) or doc.get("url") != url or doc.get("selector") != selector or doc.get("ph") != ph
            or not isinstance(doc.get("pointers"), list)
            or len(doc["pointers"]) > 4 or not all(isinstance(v, str) for v in doc["pointers"])):
        raise ValueError(f"Invalid witness locator file: {path}")
    return tuple(core.check_witness_pointer(v) for v in doc["pointers"])


def remember(domain, selector, ph, pointer):
    core.check_witness_pointer(pointer)
    url = doh.https_key_url(domain, selector, ph)
    values = [p for p in stored(domain, selector, ph) if p.partition(":")[0] != pointer.partition(":")[0]]
    if len(values) >= 4:
        raise ValueError("Too many stored witness locators")
    path = _location(url, selector, ph)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    doc = {"url": url, "selector": selector, "ph": ph, "pointers": [*values, pointer]}
    api._replace(path, json.dumps(doc).encode("ascii"))


def _request(method, endpoint, auth, **kwargs):
    try:
        with httpx.stream(method, endpoint, headers={"Authorization": auth, "Accept": "application/json", "Accept-Encoding": "identity"},
                          timeout=15, trust_env=True, follow_redirects=False, **kwargs) as res:
            if res.status_code not in (200, 201, 202):
                raise core.DiscoveryError(f"Save request returned HTTP {res.status_code}")
            data = bytearray()
            for chunk in res.iter_raw():
                if len(data) + len(chunk) > 65536:
                    raise core.DiscoveryError("Save receipt too large")
                data.extend(chunk)
            receipt = json.loads(data)
    except (ValueError, httpx.HTTPError, RecursionError) as exc:
        raise core.DiscoveryError("Could not read save receipt; check the account before retrying") from exc
    if not isinstance(receipt, dict):
        raise core.DiscoveryError("Invalid save receipt")
    return receipt


def _wayback(url, auth, expected, row):
    endpoint = "https://web.archive.org/save"
    receipt = _request("POST", endpoint, auth, data={"url": url, "force_get": "1"})
    job = receipt.get("job_id")
    if not isinstance(job, str) or not job.isascii() or not job.replace("-", "").replace("_", "").isalnum() or len(job) > 128:
        raise core.DiscoveryError("Missing Save Page Now job identifier")
    row.update(status="submitted", job=job)
    for attempt in range(21):
        if receipt.get("url", url) != url or receipt.get("job_id") != job:
            raise core.DiscoveryError("Mismatched Save Page Now receipt")
        if receipt.get("status") == "success":
            stamp = receipt.get("timestamp")
            if receipt.get("original_url") != url or not isinstance(stamp, str):
                raise core.DiscoveryError("Missing or mismatched captured URL")
            pointer = core.check_witness_pointer("ia:" + stamp)
            at = int(datetime.strptime(stamp, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp())
            if witness._get("ia", f"{witness.REPLAY['ia']}{stamp}id_/{url}", core.MAX_HTTPS_KEY,
                            time.monotonic() + 8, at) != expected:
                raise core.DiscoveryError("Captured bytes differ from the live key file")
            row.update(status="archived", pointer=pointer, link=f"{witness.REPLAY['ia']}{stamp}/{url}")
            return
        if receipt.get("status") not in ("pending", None):
            raise core.DiscoveryError("Save Page Now did not confirm the capture")
        if attempt == 20:
            row.update(status="unconfirmed", error="Save Page Now is still pending; check the job before retrying")
            return
        time.sleep(3)
        receipt = _request("GET", endpoint + "/status/" + job, auth)


def save(domain, selector, key, ids, *, ph=None, confirm=False, pointer=None):
    selected = witness.policy(ids)
    if pointer is not None and ("perma" not in selected or not core.check_witness_pointer(pointer).startswith("perma:")):
        raise ValueError("Expected a Perma.cc pointer for the selected service")
    ph = core.publication_ph(key, ph)
    url = doh.https_key_url(domain, selector, ph)
    expected = doh.fetch_https_key(domain, selector, ph, exact_url=True)
    core.validate_key_file(expected, domain, selector, None, ph, core.key_file_stem(ph) + ".json", dns_txt=key)
    access, secret = os.getenv("IA_ACCESS_KEY"), os.getenv("IA_SECRET_KEY")
    api_key = os.getenv("PERMA_API_KEY")
    results = []
    for identifier in selected:
        row = {"id": identifier, "status": "manual", "url": url}
        results.append(row)
        try:
            if identifier == "arquivo":
                row["link"] = "https://arquivo.pt/services/archivepagenow?l=en"
            elif identifier == "ia":
                row["link"] = "https://web.archive.org/save/" + url
                if confirm and (access or secret):
                    if not access or not secret:
                        raise core.DiscoveryError("Set both IA_ACCESS_KEY and IA_SECRET_KEY")
                    _wayback(url, f"LOW {access}:{secret}", expected, row)
            elif pointer:
                row.update(status="provided", link="https://perma.cc/" + pointer[6:], pointer=pointer)
            elif confirm and api_key:
                receipt = _request("POST", "https://api.perma.cc/v1/archives/", "ApiKey " + api_key, json={"url": url})
                guid = receipt.get("guid")
                targets = [receipt[name] for name in ("url", "submitted_url") if name in receipt]
                if not isinstance(guid, str) or not targets or any(t != url for t in targets) or receipt.get("is_private"):
                    raise core.DiscoveryError("Missing or mismatched public Perma.cc link")
                value = core.check_witness_pointer("perma:" + guid)
                row.update(status="submitted", link="https://perma.cc/" + guid, pointer=value)
            else:
                row["link"] = "https://perma.cc/"
            if "pointer" in row:
                remember(domain, selector, ph, row["pointer"])
        except (core.DiscoveryError, core.FormatError, OSError, ValueError, httpx.HTTPError) as exc:
            row.update(status="error", error=str(exc) if not isinstance(exc, httpx.HTTPError) else "Archive unavailable")
    return results


def add(payload: bytes, pointers=()):
    lines = []
    changed = False
    for line in core.split_sidecar(payload):
        record = core.parse(line.decode("ascii"))
        values = pointers or stored(record.domain, record.selector, api.key_fingerprint(record.public_key))
        existing = {v for k, v in record.evidence if k == "wit"}
        for value in values:
            if value not in existing:
                line += f"; wit={core.check_witness_pointer(value)}".encode("ascii")
                existing.add(value)
                changed = True
        core.parse(line.decode("ascii"))
        lines.append(line + b"\n")
    if not changed:
        raise ValueError("No new witness pointers for these records")
    result = b"".join(lines)
    core.split_sidecar(result)
    return result
