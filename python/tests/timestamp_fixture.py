"""Offline conformance issuer. Emits only public test material, never its keys."""

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from asn1crypto import keys, tsp, x509 as asn_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyhanko.sign.general import as_signing_certificate_v2, simple_cms_attribute
from pyhanko.sign.timestamps import DummyTimeStamper
from pyhanko_certvalidator.registry import SimpleCertificateStore

from sdpp import timestamps

GEN_TIME = 1795284060


def issue_chain(eku_critical=True):
    def issue(label, ca, issuer=None):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "SDPP TEST ONLY " + label)])
        issuer_key, issuer_cert = issuer if issuer else (key, None)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_cert.subject if issuer_cert else name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc)).not_valid_after(datetime(2027, 1, 1, tzinfo=timezone.utc))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
                .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), critical=True))
        if not ca:
            cert = cert.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.TIME_STAMPING]), critical=eku_critical)
        return key, cert.sign(issuer_key, hashes.SHA256())

    root = issue("root", True)
    issuer = issue("issuer", True, root)
    key, cert = issue("timestamp signer", False, issuer)
    def asn_cert(c):
        return asn_x509.Certificate.load(c.public_bytes(ser.Encoding.DER))
    certs = SimpleCertificateStore.from_certs([asn_cert(issuer[1]), asn_cert(root[1])])
    tsa_key = keys.PrivateKeyInfo.load(key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))

    class V2Stamper(DummyTimeStamper):
        def _sign_tst_info(self, data, md_algorithm, dt):
            _, attrs = super()._sign_tst_info(data, md_algorithm, dt)
            for i, attr in enumerate(attrs):
                if attr["type"].native == "signing_certificate":
                    attrs[i] = simple_cms_attribute("signing_certificate_v2", as_signing_certificate_v2(self.tsa_cert))
            return key.sign(attrs.dump(), padding.PKCS1v15(), hashes.SHA256()), attrs

    def reply(request_bytes, epoch=GEN_TIME, v2=True):
        cls = V2Stamper if v2 else DummyTimeStamper
        stamper = cls(asn_cert(cert), tsa_key, certs_to_embed=certs, fixed_dt=datetime.fromtimestamp(epoch, timezone.utc))
        return stamper.request_tsa_response(tsp.TimeStampReq.load(request_bytes)).dump()
    return root[1].public_bytes(ser.Encoding.PEM), reply


def public_example(epoch=GEN_TIME):
    vectors = Path(__file__).resolve().parents[2] / "fixtures" / "sdpp-test-vectors-00.json"
    signature = base64.b64decode(json.loads(vectors.read_bytes())["positive"]["signature_base64"])
    root, reply = issue_chain()
    query = timestamps.request(signature)
    token = timestamps.response_token(reply(query, epoch), query, signature)
    epoch, _ = timestamps.validator(timestamps.load_roots(root))(token, signature)
    return {"note": "Public test-only TSA and token for the positive detached vector; never use this root for live verification.",
            "signature_imprint_sha256": hashlib.sha256(signature).hexdigest(),
            "trusted_time": epoch, "tsa_root_pem": root.decode("ascii"),
            "token_base64": base64.b64encode(token).decode("ascii")}


if __name__ == "__main__":
    print(json.dumps(public_example(), indent=2))
