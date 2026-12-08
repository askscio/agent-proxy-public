import pytest
from cryptography.hazmat.primitives import serialization

from agent_proxy.secrets import Credential
from scripts.prepare_local import certificate, key_pair, private_pem


@pytest.fixture(scope="session")
def material():
    key = key_pair()
    cert = certificate(key, "unit test")
    return Credential(
        "v1", cert.public_bytes(serialization.Encoding.PEM).decode(), private_pem(key)
    )


@pytest.fixture
def keys(material):
    from cryptography import x509

    public = x509.load_pem_x509_certificate(material.certificate.encode()).public_key()
    return material.private_key, public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
