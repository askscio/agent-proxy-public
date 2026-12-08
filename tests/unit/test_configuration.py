import json
import os
import time
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import boto3
import pytest
import yaml
from botocore.stub import Stubber

from agent_proxy.models import Rejection
from agent_proxy.secrets import AwsSecretProvider
from agent_proxy.service import load_runtime
from agent_proxy.tokens import AccessToken, MicrosoftTokenFetcher
from scripts.prepare_local import prepare


@pytest.fixture
def configuration(tmp_path):
    prepare(tmp_path)
    data = json.loads(
        json.dumps(yaml.safe_load((tmp_path / "service.yaml").read_text()))
        .replace("/fixtures", str(tmp_path))
        .replace("/app/policies", str(Path("policies").resolve()))
    )
    return tmp_path / "service.yaml", data


def test_load_local_configuration(configuration):
    path, data = configuration
    path.write_text(yaml.safe_dump(data))
    runtime = load_runtime(str(path))
    assert set(runtime.tokens.profiles) == {"primary", "secondary"}


def test_aws_configuration_rotates_tokens_and_denies_on_secret_failure(
    configuration, material, monkeypatch
):
    path, data = configuration
    secret_arn = "arn:aws:secretsmanager:eu-central-1:123456789012:secret:app-AbCdEf"
    data["secret_provider"] = "aws"
    data["profiles"]["primary"]["secret_reference"] = secret_arn
    path.write_text(yaml.safe_dump(data))

    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)
    monkeypatch.delenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", raising=False)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    client = boto3.Session(
        aws_access_key_id="testing", aws_secret_access_key="testing", region_name="eu-central-1"
    ).client("secretsmanager")
    monkeypatch.setattr("agent_proxy.secrets.boto3.client", lambda *_args, **_kwargs: client)
    tokens = load_runtime(str(path)).tokens
    fetcher = Mock(spec=MicrosoftTokenFetcher)
    fetcher.fetch.side_effect = [
        AccessToken("initial-token", time.time() + 3600),
        AccessToken("rotated-token", time.time() + 3600),
    ]
    tokens.fetcher = fetcher

    params = {"SecretId": secret_arn, "VersionStage": "AWSCURRENT"}
    payload = json.dumps({"certificate": material.certificate, "private_key": material.private_key})
    with Stubber(client) as stub:
        for version in ("a" * 32, "a" * 32, "b" * 32):
            stub.add_response(
                "get_secret_value", {"SecretString": payload, "VersionId": version}, params
            )
        stub.add_client_error(
            "get_secret_value",
            service_error_code="AccessDeniedException",
            http_status_code=403,
            expected_params=params,
        )
        stub.add_response(
            "get_secret_value", {"SecretBinary": b"unexpected", "VersionId": "c" * 32}, params
        )

        assert tokens.get("primary", "graph").value == "initial-token"
        assert tokens.get("primary", "graph").value == "initial-token"
        assert tokens.get("primary", "graph").value == "rotated-token"
        with pytest.raises(Rejection, match="secret_unavailable"):
            tokens.get("primary", "graph")
        with pytest.raises(Rejection, match="secret_invalid"):
            tokens.get("primary", "graph")
        stub.assert_no_pending_responses()
    assert fetcher.fetch.call_count == 2


def test_aws_environment_credentials_take_precedence_over_unused_ecs_uri(monkeypatch):
    for name in os.environ.copy():
        if name.startswith("AWS_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-central-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test-env-access-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-env-secret-key")
    monkeypatch.setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "unused-invalid-path")

    url = AwsSecretProvider().client.generate_presigned_url(
        "get_secret_value", Params={"SecretId": "test-secret"}
    )
    assert parse_qs(urlsplit(url).query)["X-Amz-Credential"][0].startswith("test-env-access-key/")


@pytest.mark.parametrize(
    "change",
    [
        "tls",
        "scope",
        "profile",
        "hook_url",
        "hook_timeout",
        "signer_profile",
        "callback",
        "callback_type",
    ],
)
def test_invalid_configuration_fails_at_startup(configuration, change):
    path, data = configuration
    if change == "tls":
        data["microsoft"]["ca_bundle"] = False
    elif change == "scope":
        data["profiles"]["primary"]["scopes"]["graph"] = "https://evil.test/.default"
    elif change == "profile":
        data["profiles"]["primary"]["tenant_id"] = "common"
    elif change == "hook_url":
        data["customer_hook"]["url"] = "http://customer.test/hook"
    elif change == "callback":
        data["profiles"]["primary"]["notification_urls"] = ["https://user:password@evil.test/hook"]
    elif change == "callback_type":
        data["profiles"]["primary"]["notification_urls"] = "https://evil.test/hook"
    elif change == "hook_timeout":
        data["customer_hook"]["timeout"] = 0
    else:
        data["signers"]["local"]["profiles"].append("unknown")
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ValueError):
        load_runtime(str(path))


def test_gateway_only_routes_configured_destinations_and_uses_public_roots():
    from scripts.render_gateway import gateway_config

    config = gateway_config(["graph.microsoft.com"], "/certificates")
    routes = config["binds"][1]["listeners"][0]["routes"]
    assert {tuple(r["hostnames"]) for r in routes} == {("graph.microsoft.com",)}
    data = next(route for route in routes if not route["name"].endswith("_downloads"))
    assert "root" not in data["policies"]["backendTLS"]
