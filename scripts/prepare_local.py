"""Create disposable credentials and configs exclusively for the local harness."""

import argparse
import copy
import datetime
import json
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from agent_proxy.gateway_config import gateway_config


def key_pair() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def private_pem(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def certificate(
    key: rsa.RSAPrivateKey,
    name: str,
    issuer: x509.Certificate | None = None,
    issuer_key: rsa.RSAPrivateKey | None = None,
    names: list[str] | None = None,
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(value) for value in names]), critical=False
        )
    return builder.sign(issuer_key or key, hashes.SHA256())


def prepare(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    ca_key = key_pair()
    ca = certificate(ca_key, "Agent Proxy disposable test CA")
    root.joinpath("ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    root.joinpath("ca.key").write_text(private_pem(ca_key))
    gateway_ca_key = key_pair()
    gateway_ca = certificate(gateway_ca_key, "Disposable task gateway CA").public_bytes(
        serialization.Encoding.PEM
    )
    root.joinpath("task-gateway-ca.pem").write_bytes(gateway_ca)
    gateway_secret = json.dumps(
        {"certificate": gateway_ca.decode(), "private_key": private_pem(gateway_ca_key)}
    )
    root.joinpath("gateway-ca.json").write_text(gateway_secret)
    server_key = key_pair()
    server = certificate(
        server_key,
        "mock",
        ca,
        ca_key,
        [
            "mock",
            "graph.microsoft.test",
            "tenant.sharepoint.test",
            "login.microsoftonline.test",
            "evil.test",
        ],
    )
    root.joinpath("server.pem").write_bytes(server.public_bytes(serialization.Encoding.PEM))
    root.joinpath("server.key").write_text(private_pem(server_key))
    signer = key_pair()
    root.joinpath("signer.key").write_text(private_pem(signer))
    root.joinpath("signer.pub").write_bytes(
        signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    for name in ("credential", "rotated_credential"):
        app_key = key_pair()
        app_cert = certificate(app_key, "Disposable Microsoft client test certificate")
        root.joinpath(name + ".json").write_text(
            json.dumps(
                {
                    "certificate": app_cert.public_bytes(serialization.Encoding.PEM).decode(),
                    "private_key": private_pem(app_key),
                }
            )
        )
    hosts = {"graph.microsoft.test": "graph", "tenant.sharepoint.test": "sharepoint"}
    scopes = {
        "graph": "https://graph.microsoft.test/.default",
        "sharepoint": "https://tenant.sharepoint.test/.default",
    }
    profiles = {
        name: {
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": client_id,
            "secret_reference": "/fixtures/credential.json",
            "hosts": hosts,
            "download_hosts": ["tenant.sharepoint.test", "untrusted.sharepoint.test"],
            "scopes": scopes,
            "notification_urls": [
                "https://tenant.glean.test/datasources/microsoft/webhook/o365sharepoint"
            ],
        }
        for name, client_id in {
            "primary": "22222222-2222-2222-2222-222222222222",
            "secondary": "33333333-3333-3333-3333-333333333333",
        }.items()
    }
    service = {
        "policy_file": "/app/policies/microsoft.yaml",
        "profiles": profiles,
        "signers": {
            "local": {"public_key_file": "/fixtures/signer.pub", "profiles": list(profiles)}
        },
        "secret_provider": "development_file",
        "microsoft": {
            "authority_host": "login.microsoftonline.test",
            "ca_bundle": "/fixtures/ca.pem",
        },
        "customer_hook": {"url": "https://mock/__hook__", "timeout": 0.25},
    }
    root.joinpath("service.yaml").write_text(yaml.safe_dump(service))
    task_service = copy.deepcopy(service)
    task_signer = task_service["signers"]["local"]
    task_signer.pop("public_key_file")
    task_signer["public_key_pem"] = root.joinpath("signer.pub").read_text()
    root.joinpath("task-service.json").write_text(json.dumps(task_service))
    root.joinpath("gateway.yaml").write_text(
        yaml.safe_dump(
            gateway_config(list(hosts), "/fixtures", upstream_ca="/fixtures/ca.pem"),
            sort_keys=False,
        )
    )
    # Independent gateways exercise trust and authorization dependency failures.
    for variant in ("bad_ca", "bad_hostname", "authz_down", "client_hostname", "public_roots"):
        config = copy.deepcopy(
            gateway_config(list(hosts), "/fixtures", upstream_ca="/fixtures/ca.pem")
        )
        for route in config["binds"][1]["listeners"][0]["routes"]:
            if route["name"].endswith("_downloads"):
                if variant == "authz_down":
                    route["backends"] = [{"host": "authz:9999"}]
                continue
            if variant == "public_roots":
                route["policies"]["backendTLS"].pop("root")
            elif variant == "bad_ca":
                route["policies"]["backendTLS"]["root"] = "/fixtures/untrusted.pem"
            elif variant == "bad_hostname":
                route["policies"]["backendTLS"]["hostname"] = "wrong-host.invalid"
            elif variant == "authz_down":
                route["policies"]["extAuthz"]["host"] = "authz:9999"
        if variant == "client_hostname":
            config["binds"][1]["listeners"][0]["tls"] = {
                "mode": "static",
                "cert": "/fixtures/wrong_host.pem",
                "key": "/fixtures/server.key",
            }
        root.joinpath(f"gateway_{variant}.yaml").write_text(yaml.safe_dump(config))
    root.joinpath("wrong_host.pem").write_bytes(
        certificate(
            server_key, "wrong-host.invalid", ca, ca_key, ["wrong-host.invalid"]
        ).public_bytes(serialization.Encoding.PEM)
    )
    other_key = key_pair()
    root.joinpath("untrusted.pem").write_bytes(
        certificate(other_key, "Untrusted test CA").public_bytes(serialization.Encoding.PEM)
    )
    root.joinpath("leak_markers.json").write_text("[]")
    # All keys here are generated, disposable harness material shared with unprivileged containers.
    for path in root.iterdir():
        if path.name == "gateway-ca.json":
            path.chmod(0o600)
        else:
            path.chmod(0o666 if path.name in ("leak_markers.json", "credential.json") else 0o644)
    root.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    prepare(parser.parse_args().directory)
