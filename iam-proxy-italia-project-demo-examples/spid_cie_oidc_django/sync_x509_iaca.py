#!/usr/bin/env python3
"""Import demo IACA PEM+key into the Trust Anchor DB and export the public PEM.

Disk files are the source of truth for the demo leaf chains. Do not create a new
self-signed CA here; that would break OpenID4VCI/VP leaf verification.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import django


def _setup_django() -> None:
    # Entrypoint runs this as /sync_x509_iaca.py with cwd /django-project.
    project_root = str(Path.cwd())
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "federation_authority.settings")
    django.setup()


def _public_numbers(key):
    return key.public_key().public_numbers()


def main() -> int:
    cert_path = Path(
        os.environ.get(
            "IACA_CERT_PEM",
            "/certs/x509/trust-anchor.example.org.pem",
        )
    )
    key_path = Path(
        os.environ.get(
            "IACA_KEY_PEM",
            "/certs/x509-ca/trust-anchor.example.org.key.pem",
        )
    )
    export_dir = os.environ.get("X509_EXPORT_DIR", "/certs/x509")
    trust_anchor_url = os.environ.get(
        "TRUST_ANCHOR_URL",
        "http://trust-anchor.example.org:5002",
    ).rstrip("/")
    crl_url = f"{trust_anchor_url}/x509/crl.pem"

    if not cert_path.is_file():
        print(f"ERROR: IACA certificate not found: {cert_path}", file=sys.stderr)
        return 1
    if not key_path.is_file():
        print(f"ERROR: IACA private key not found: {key_path}", file=sys.stderr)
        return 1

    _setup_django()

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from spid_cie_oidc.entity.models import X509CertificateAuthority
    from spid_cie_oidc.entity.x509_services import export_ca_pem

    cert_pem = cert_path.read_text(encoding="utf-8").strip() + "\n"
    key_pem = key_path.read_text(encoding="utf-8").strip() + "\n"

    cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
    if _public_numbers(key) != cert.public_key().public_numbers():
        print(
            f"ERROR: private key {key_path} does not match certificate {cert_path}",
            file=sys.stderr,
        )
        return 1

    cn_attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    ca_name = cn_attrs[0].value if cn_attrs else "trust-anchor.example.org"

    existing = X509CertificateAuthority.objects.filter(name=ca_name).first()
    if existing is not None:
        existing_norm = existing.certificate_pem.strip()
        incoming_norm = cert_pem.strip()
        if existing_norm != incoming_norm:
            print(
                f"WARNING: X509CertificateAuthority {ca_name!r} already exists with a "
                "different certificate; skipping overwrite to avoid breaking issued leaves.",
                file=sys.stderr,
            )
            ca = existing
        else:
            updated = False
            if existing.private_key_pem.strip() != key_pem.strip():
                existing.private_key_pem = key_pem
                updated = True
            if existing.crl_url != crl_url:
                existing.crl_url = crl_url
                updated = True
            if not existing.is_active:
                existing.is_active = True
                updated = True
            if not existing.is_root:
                existing.is_root = True
                updated = True
            if updated:
                existing.save()
                print(f"Updated X509CertificateAuthority {ca_name!r} metadata from disk.")
            else:
                print(f"X509CertificateAuthority {ca_name!r} already matches disk.")
            ca = existing
    else:
        ca = X509CertificateAuthority.objects.create(
            name=ca_name,
            certificate_pem=cert_pem,
            private_key_pem=key_pem,
            crl_url=crl_url,
            is_active=True,
            is_root=True,
            notes="Imported from demo IACA PEM+key at trust-anchor bootstrap",
        )
        print(f"Created X509CertificateAuthority {ca_name!r} from {cert_path}.")

    out = export_ca_pem(ca, export_dir)
    print(f"Exported CA public PEM to {out}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
