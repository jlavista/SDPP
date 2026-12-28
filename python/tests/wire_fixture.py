"""Synthetic DNS packets and a fresh Python-signed ML-DSA sample for offline interop tests."""
import base64
import json
import sys
from pathlib import Path

import dns.dnssec
import dns.flags
import dns.message
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sdpp  # noqa: E402


def opt_out_packets(algorithm=13):
    parent = dns.name.from_text("org.")
    private = (ec.generate_private_key(ec.SECP256R1()) if algorithm == 13
               else rsa.generate_private_key(public_exponent=65537, key_size=2048))
    key = dns.dnssec.make_dnskey(private.public_key(), algorithm)
    keys = dns.message.make_response(dns.message.make_query(parent, "DNSKEY", id=0))
    keys.flags |= dns.flags.RA | dns.flags.AD
    keys.answer.append(dns.rrset.from_rdata(parent, 60, key))

    denial = dns.message.make_response(dns.message.make_query("example.org.", "DS", id=0))
    denial.flags |= dns.flags.RA
    denial.authority.append(dns.rrset.from_text(parent, 60, "IN", "SOA", "ns.org. admin.org. 1 1 1 1 1"))
    # A one-record circular NSEC3 chain: the matching parent also covers its unsigned child.
    hashed = dns.dnssec.nsec3_hash(parent, b"", 0, 1)
    proof = dns.rrset.from_text(f"{hashed}.org.", 60, "IN", "NSEC3", f"1 1 0 - {hashed} NS SOA RRSIG DNSKEY NSEC3PARAM")
    signature = dns.dnssec.sign(proof, private, parent, key, lifetime=3600)
    denial.authority.extend([proof, dns.rrset.from_rdata(proof.name, 60, signature)])
    return denial, keys


if __name__ == "__main__":
    content = b"Fresh interop sample\r\n"
    key = sdpp.generate_key()
    sample = sdpp.sign_detached(content, "example.org", "key1", key, time=1,
                                source="https://source.example/never-fetch")
    txt = sdpp.dns_txt_record(sdpp.public_key(key))
    body = sdpp.https_key_file(key, "example.org", "key1").removesuffix("\n") + "\r\n"
    proofs = {str(alg): [base64.b64encode(packet.to_wire()).decode() for packet in opt_out_packets(alg)]
              for alg in (8, 13)}
    print(json.dumps({"content": base64.b64encode(content).decode(), "record": sample.decode().rstrip("\n"),
                      "txt": txt, "body": body, "proofs": proofs}))
