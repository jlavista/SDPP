"""A test-only RFC 3161 authority (RSA root, intermediate and timestamp signer) for offline tests. Never trust its root
outside tests."""

from __future__ import annotations

from datetime import datetime, timezone

from asn1crypto import keys, tsp, x509 as asn_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyhanko.sign.general import as_signing_certificate_v2, simple_cms_attribute
from pyhanko.sign.timestamps import DummyTimeStamper
from pyhanko_certvalidator.registry import SimpleCertificateStore

GEN_TIME = 1795284060  # 2026-11-21T18:01:00Z
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2027, 1, 1, tzinfo=timezone.utc)
LEAF_NOT_AFTER = datetime(2026, 12, 15, tzinfo=timezone.utc)


def issue_chain(eku_critical: bool = True, label: str = "SDPP TEST ONLY"):
    """(root PEM, reply(request, epoch=GEN_TIME, v2=True, accuracy=None) -> TimeStampResp DER); `accuracy` is a
    TSTInfo Accuracy such as {"seconds": 1}, omitted by default."""
    def issue(name_text, ca, issuer=None, not_after=NOT_AFTER):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, f"{label} {name_text}")])
        issuer_key, issuer_cert = issuer if issuer else (key, None)
        cert = (x509.CertificateBuilder().subject_name(name)
                .issuer_name(issuer_cert.subject if issuer_cert else name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(NOT_BEFORE).not_valid_after(not_after)
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                               critical=False)
                .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), critical=True))
        if not ca:
            cert = cert.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.TIME_STAMPING]),
                                      critical=eku_critical)
        return key, cert.sign(issuer_key, hashes.SHA256())

    root = issue("root", True)
    issuer = issue("issuer", True, root)
    key, cert = issue("timestamp signer", False, issuer, LEAF_NOT_AFTER)

    def asn_cert(c):
        return asn_x509.Certificate.load(c.public_bytes(ser.Encoding.DER))

    certs = SimpleCertificateStore.from_certs([asn_cert(issuer[1]), asn_cert(root[1])])
    tsa_key = keys.PrivateKeyInfo.load(key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                                                         ser.NoEncryption()))

    class V2Stamper(DummyTimeStamper):
        def _sign_tst_info(self, data, md_algorithm, dt):
            _, attrs = super()._sign_tst_info(data, md_algorithm, dt)
            for i, attr in enumerate(attrs):
                if attr["type"].native == "signing_certificate":
                    attrs[i] = simple_cms_attribute("signing_certificate_v2", as_signing_certificate_v2(self.tsa_cert))
            return key.sign(attrs.dump(), padding.PKCS1v15(), getattr(hashes, md_algorithm.upper())()), attrs

    def reply(request_bytes: bytes, epoch: float = GEN_TIME, v2: bool = True, accuracy: dict | None = None) -> bytes:
        cls = V2Stamper if v2 else DummyTimeStamper
        stamper = cls(asn_cert(cert), tsa_key, certs_to_embed=certs,
                      fixed_dt=datetime.fromtimestamp(epoch, timezone.utc))
        if accuracy is not None:
            build = stamper._build_tst_info

            def build_with_accuracy(message_imprint, dt, req):
                info = build(message_imprint, dt, req)
                info["accuracy"] = tsp.Accuracy(accuracy)
                return info
            stamper._build_tst_info = build_with_accuracy
        return stamper.request_tsa_response(tsp.TimeStampReq.load(request_bytes)).dump()

    return root[1].public_bytes(ser.Encoding.PEM), reply
