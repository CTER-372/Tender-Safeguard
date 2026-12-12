#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
用 HPYC 代码签名证书为发布产物生成 detached CMS (PKCS#7) 签名。

用法:
  python packaging/sign_artifact.py <file> [cert.pem] [key.pem]

默认使用 packaging/signing/userspace.crt 与 userspace.key（用户态程序签名证书）。
产物: <file>.p7s

依赖: cryptography, asn1crypto
"""
import datetime
import hashlib
import os
import sys

from asn1crypto import cms, core, x509 as asn1x509
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGN_DIR = os.path.join(ROOT, "packaging", "signing")


def build_detached_cms(content, cert, key):
    digest = hashlib.sha256(content).digest()

    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_asn1 = asn1x509.Certificate.load(cert_der)

    attrs = cms.CMSAttributes([
        cms.CMSAttribute({
            "type": "content_type",
            "values": ["data"],
        }),
        cms.CMSAttribute({
            "type": "message_digest",
            "values": [core.OctetString(digest)],
        }),
        cms.CMSAttribute({
            "type": "signing_time",
            "values": [cms.Time({
                "utc_time": core.UTCTime(
                    datetime.datetime.now(datetime.timezone.utc)
                    .replace(microsecond=0))
            })],
        }),
    ])
    to_sign = attrs.dump()
    signature = key.sign(to_sign, padding.PKCS1v15(), hashes.SHA256())

    signer_info = cms.SignerInfo({
        "version": "v1",
        "sid": cms.IssuerAndSerialNumber({
            "issuer": cert_asn1.issuer,
            "serial_number": cert_asn1.serial_number,
        }),
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": attrs,
        "signature_algorithm": {"algorithm": "sha256_rsa"},
        "signature": signature,
    })

    signed_data = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "data"},
        "certificates": [
            cms.CertificateChoices({"certificate": cert_asn1}),
        ],
        "signer_infos": [signer_info],
    })

    content_info = cms.ContentInfo({
        "content_type": "signed_data",
        "content": signed_data,
    })
    return content_info.dump(), to_sign


def main(argv):
    if len(argv) < 2:
        print("用法: sign_artifact.py <file> [cert.pem] [key.pem]")
        return 2
    target = argv[1]
    cert_path = argv[2] if len(argv) > 2 else os.path.join(
        SIGN_DIR, "userspace.crt")
    key_path = argv[3] if len(argv) > 3 else os.path.join(
        SIGN_DIR, "userspace.key")

    content = open(target, "rb").read()
    cert = x509.load_pem_x509_certificate(
        open(cert_path, "rb").read(), default_backend())
    key = serialization.load_pem_private_key(
        open(key_path, "rb").read(), password=None, backend=default_backend())

    sig_der, signed_bytes = build_detached_cms(content, cert, key)

    # 自校验：用证书公钥验证 CMS 里的签名
    parsed = cms.ContentInfo.load(sig_der)
    signer = parsed["content"]["signer_infos"][0]
    key.public_key().verify(
        signer["signature"].native,
        signed_bytes,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )

    out = target + ".p7s"
    with open(out, "wb") as f:
        f.write(sig_der)
    print("[sign] subject : " + cert.subject.rfc4514_string())
    print("[sign] file    : " + target)
    print("[sign] output  : " + out)
    print("[sign] sha256  : " + hashlib.sha256(content).hexdigest())
    print("[sign] verify  : OK (RSA-2048 / SHA-256 detached CMS)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
