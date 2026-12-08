"""Materialize an injected interception CA and gateway config on a task volume."""

import argparse
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, PublicKeyAlgorithmOID

from agent_proxy.gateway_config import gateway_config
from agent_proxy.secrets import parse_credential

_GATEWAY_OWNER = (65532, 65532)
_HOSTNAME = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
)
_SUBJECT_STRING_TYPES = {
    "BMPString",
    "IA5String",
    "PrintableString",
    "T61String",
    "UniversalString",
    "UTF8String",
}


def _inside_dns_subtree(host: str, subtree: str) -> bool:
    subtree = subtree.lower()
    if subtree.startswith("."):
        return host.endswith(subtree)
    return not subtree or host == subtree or host.endswith(f".{subtree}")


def _validate_ca_hosts(cert: x509.Certificate, hosts: list[str]) -> None:
    try:
        purposes = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        pass
    else:
        if ExtendedKeyUsageOID.SERVER_AUTH not in purposes:
            raise ValueError("CA cannot be used for TLS server authentication")

    try:
        constraints = cert.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return
    permitted = [
        name.value
        for name in constraints.permitted_subtrees or ()
        if isinstance(name, x509.DNSName)
    ]
    excluded = [
        name.value for name in constraints.excluded_subtrees or () if isinstance(name, x509.DNSName)
    ]
    for host in hosts:
        if (
            permitted and not any(_inside_dns_subtree(host, subtree) for subtree in permitted)
        ) or any(_inside_dns_subtree(host, subtree) for subtree in excluded):
            raise ValueError("CA DNS name constraints exclude a configured gateway host")


def _gateway_ca(secret: str, hosts: list[str]) -> tuple[bytes, bytes]:
    pair = parse_credential(secret.encode(), "startup")
    cert = x509.load_pem_x509_certificate(pair.certificate.encode())
    now = datetime.now(UTC)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError("CA is not currently valid")
    if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("interception certificate must be a CA")
    # The pinned gateway's issuer parser accepts one attribute per RDN and stores each OID once.
    subject = cert.subject
    if (
        not subject.rdns
        or any(len(rdn) != 1 for rdn in subject.rdns)
        or len({attribute.oid for attribute in subject}) != len(subject.rdns)
    ):
        raise ValueError("unsupported CA subject format")
    # NameAttribute exposes the parsed ASN.1 string tag through _type.
    if any(attribute._type.name not in _SUBJECT_STRING_TYPES for attribute in subject):
        raise ValueError("unsupported CA subject attribute encoding")
    try:
        usages = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usages = None
    if usages is not None and not usages.key_cert_sign:
        raise ValueError("CA cannot sign certificates")

    key = serialization.load_pem_private_key(pair.private_key.encode(), password=None)
    if (
        cert.public_key_algorithm_oid != PublicKeyAlgorithmOID.RSAES_PKCS1_v1_5
        or not isinstance(key, rsa.RSAPrivateKey)
        or not 2048 <= key.key_size <= 8192
    ):
        raise ValueError("interception CA requires a 2048–8192-bit key with rsaEncryption")
    _validate_ca_hosts(cert, hosts)
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def write_gateway_files(
    output: Path,
    ca_secret: str,
    hosts_json: str,
    owner: tuple[int, int] = _GATEWAY_OWNER,
    test_upstream_ca: str | None = None,
) -> None:
    hosts = json.loads(hosts_json)
    if (
        not isinstance(hosts, list)
        or not hosts
        or any(
            not isinstance(host, str) or len(host) > 253 or not _HOSTNAME.fullmatch(host)
            for host in hosts
        )
    ):
        raise ValueError("gateway hosts must be exact lowercase DNS names")
    certificate, key = _gateway_ca(ca_secret, hosts)
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError("gateway output already exists")
    config = gateway_config(
        hosts, str(output), authz_host="127.0.0.1:9000", upstream_ca=test_upstream_ca
    )
    files = {
        "ca.pem": certificate,
        "ca.key": key,
        "gateway.yaml": yaml.safe_dump(config, sort_keys=False).encode(),
    }

    # The parent is a dedicated volume with one writer. Publish all files together.
    with TemporaryDirectory(dir=output.parent, prefix=".gateway-") as name:
        staging = Path(name)
        for filename, content in files.items():
            path = staging / filename
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
            os.chown(path, *owner)
        os.chown(staging, *owner)
        staging.rename(output)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=Path("/run/agent-proxy/gateway"))
    parser.add_argument("--test-upstream-ca", help="Local harness override for upstream TLS roots")
    args = parser.parse_args()
    try:
        write_gateway_files(
            args.output_dir,
            os.environ.pop("AGENT_PROXY_GATEWAY_CA"),
            os.environ["AGENT_PROXY_GATEWAY_HOSTS"],
            test_upstream_ca=args.test_upstream_ca,
        )
    except Exception:
        raise SystemExit(
            "Gateway bootstrap failed. Check the CA, host list, and task volume."
        ) from None
