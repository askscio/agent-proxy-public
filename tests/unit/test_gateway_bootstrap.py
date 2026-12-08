import json
import os
import stat
import sys

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agent_proxy.gateway_bootstrap import main, write_gateway_files
from agent_proxy.models import Rejection
from scripts.prepare_local import certificate, key_pair, private_pem


def ca_secret(material):
    return json.dumps({"certificate": material.certificate, "private_key": material.private_key})


def custom_ca_secret(material, *, subject=None, extension=None):
    key = serialization.load_pem_private_key(material.private_key.encode(), password=None)
    ca = x509.load_pem_x509_certificate(material.certificate.encode())
    subject = ca.subject if subject is None else subject
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ca.not_valid_before_utc)
        .not_valid_after(ca.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    if extension is not None:
        builder = builder.add_extension(extension, critical=True)
    custom_ca = builder.sign(key, hashes.SHA256())
    return json.dumps(
        {
            "certificate": custom_ca.public_bytes(serialization.Encoding.PEM).decode(),
            "private_key": material.private_key,
        }
    )


def test_bootstrap_publishes_private_gateway_files(tmp_path, material):
    output = tmp_path / "gateway"
    hosts = '["graph.microsoft.com", "contoso.sharepoint.com"]'
    owner = (os.getuid(), os.getgid())
    write_gateway_files(output, ca_secret(material), hosts, owner=owner)

    directory = output.stat()
    assert stat.S_IMODE(directory.st_mode) == 0o700
    assert (directory.st_uid, directory.st_gid) == owner
    for path in output.iterdir():
        info = path.stat()
        assert stat.S_IMODE(info.st_mode) == 0o400
        assert (info.st_uid, info.st_gid) == owner

    config = yaml.safe_load(output.joinpath("gateway.yaml").read_text())
    listener = config["binds"][1]["listeners"][0]
    assert listener["tls"] == {
        "mode": "dynamicCa",
        "cert": str(output / "ca.pem"),
        "key": str(output / "ca.key"),
    }
    routes = [route for route in listener["routes"] if "extAuthz" in route["policies"]]
    assert {route["hostnames"][0] for route in routes} == set(json.loads(hosts))
    for route in routes:
        assert route["policies"]["extAuthz"]["host"] == "127.0.0.1:9000"
        assert "root" not in route["policies"]["backendTLS"]
    with pytest.raises(FileExistsError):
        write_gateway_files(output, ca_secret(material), hosts, owner=owner)


def test_bootstrap_rejects_mismatched_key(tmp_path, material):
    secret = json.dumps(
        {"certificate": material.certificate, "private_key": private_pem(key_pair())}
    )
    with pytest.raises(Rejection, match="secret_invalid"):
        write_gateway_files(tmp_path / "gateway", secret, '["graph.microsoft.com"]')
    assert list(tmp_path.iterdir()) == []


def test_bootstrap_rejects_leaf_certificate(tmp_path, material):
    issuer = x509.load_pem_x509_certificate(material.certificate.encode())
    issuer_key = serialization.load_pem_private_key(material.private_key.encode(), password=None)
    key = key_pair()
    leaf = certificate(key, "test leaf", issuer, issuer_key)
    secret = json.dumps(
        {
            "certificate": leaf.public_bytes(serialization.Encoding.PEM).decode(),
            "private_key": private_pem(key),
        }
    )

    with pytest.raises(ValueError, match="must be a CA"):
        write_gateway_files(tmp_path / "gateway", secret, '["graph.microsoft.com"]')
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("subject_format", ["multi-valued", "repeated-attribute"])
def test_bootstrap_rejects_unsupported_ca_subject(tmp_path, material, subject_format):
    engineering = x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Engineering")
    security = x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Security")
    subject = x509.Name(
        [x509.RelativeDistinguishedName([engineering, security])]
        if subject_format == "multi-valued"
        else [
            x509.RelativeDistinguishedName([engineering]),
            x509.RelativeDistinguishedName([security]),
        ]
    )
    secret = custom_ca_secret(material, subject=subject)

    with pytest.raises(ValueError, match="unsupported CA subject format"):
        write_gateway_files(tmp_path / "gateway", secret, '["graph.microsoft.com"]')
    assert list(tmp_path.iterdir()) == []


def test_bootstrap_rejects_bit_string_subject_attribute(tmp_path, material):
    subject = x509.Name(
        [
            x509.NameAttribute(
                NameOID.X500_UNIQUE_IDENTIFIER, b"\x00\x12\x34", _type=_ASN1Type.BitString
            )
        ]
    )
    secret = custom_ca_secret(material, subject=subject)
    with pytest.raises(ValueError, match="unsupported CA subject attribute encoding"):
        write_gateway_files(tmp_path / "gateway", secret, '["graph.microsoft.com"]')
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("extension", "message"),
    [
        (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), "TLS server authentication"),
        (x509.NameConstraints([x509.DNSName(".example.net")], None), "DNS name constraints"),
        (x509.NameConstraints(None, [x509.DNSName("microsoft.com")]), "DNS name constraints"),
    ],
)
def test_bootstrap_rejects_ca_that_cannot_issue_for_configured_host(
    tmp_path, material, extension, message
):
    secret = custom_ca_secret(material, extension=extension)
    with pytest.raises(ValueError, match=message):
        write_gateway_files(tmp_path / "gateway", secret, '["graph.microsoft.com"]')
    assert list(tmp_path.iterdir()) == []


def test_bootstrap_rejects_wildcard_host(tmp_path, material):
    with pytest.raises(ValueError, match="exact lowercase DNS names"):
        write_gateway_files(tmp_path / "gateway", ca_secret(material), '["*.sharepoint.com"]')
    assert list(tmp_path.iterdir()) == []


def test_bootstrap_cli_reports_invalid_secret_without_showing_it(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["bootstrap", "--output-dir", str(tmp_path / "gateway")])
    monkeypatch.setenv("AGENT_PROXY_GATEWAY_CA", "invalid-secret-material")
    monkeypatch.setenv("AGENT_PROXY_GATEWAY_HOSTS", '["graph.microsoft.com"]')

    with pytest.raises(SystemExit, match=r"^Gateway bootstrap failed\.") as error:
        main()
    assert "invalid-secret-material" not in str(error.value)
    assert list(tmp_path.iterdir()) == []
