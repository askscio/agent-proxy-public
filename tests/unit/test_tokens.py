import concurrent.futures
import dataclasses
import json
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_proxy.models import Rejection
from agent_proxy.secrets import (
    FakeSecretProvider,
    FileSecretProvider,
    GcpSecretProvider,
    parse_credential,
)
from agent_proxy.tokens import AccessToken, Profile, TokenManager


class Fetcher:
    def __init__(self, clock):
        self.clock = clock
        self.calls = []
        self.error = False

    def fetch(self, profile, scope, credential):
        self.calls.append((profile.tenant_id, profile.client_id, scope, credential.version))
        time.sleep(0.005)
        if self.error:
            raise Rejection("token_unavailable", 503)
        return AccessToken(f"SECRET-{len(self.calls)}", self.clock() + 120)


@pytest.fixture
def manager(material):
    now = [1000.0]
    secrets = FakeSecretProvider({"secret": material})
    profile = Profile(
        "tenant",
        "app",
        "secret",
        {"graph.test": "graph"},
        {"graph": "graph/.default", "sharepoint": "sharepoint/.default"},
    )
    profiles = {
        "primary": profile,
        "secondary": dataclasses.replace(profile, client_id="other"),
        "tenant": dataclasses.replace(profile, tenant_id="other-tenant"),
    }
    fetcher = Fetcher(lambda: now[0])
    return TokenManager(profiles, secrets, fetcher, clock=lambda: now[0]), fetcher, secrets, now


def test_cache_expiry_and_coalescing(manager):
    tokens, fetcher, _, now = manager
    barrier = threading.Barrier(12)

    def get(_):
        barrier.wait()
        return tokens.get("primary", "graph")

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
        values = list(executor.map(get, range(12)))
    assert len({v.value for v in values}) == len(fetcher.calls) == 1
    now[0] += 61
    assert tokens.get("primary", "graph").value != values[0].value
    assert len(fetcher.calls) == 2
    now[0] += 121
    fetcher.error = True
    with pytest.raises(Rejection):
        tokens.get("primary", "graph")


def test_profile_audience_tenant_rotation_and_readiness(manager, material):
    tokens, fetcher, secrets, _ = manager
    values = [
        tokens.get(p, r).value
        for p, r in [
            ("primary", "graph"),
            ("primary", "sharepoint"),
            ("secondary", "graph"),
            ("tenant", "graph"),
        ]
    ]
    assert len(set(values)) == 4
    assert len(set(fetcher.calls)) == 4
    secrets.credentials["secret"] = dataclasses.replace(material, version="v2")
    assert tokens.ready("primary")
    assert fetcher.calls[-1][-1] == "v2"
    assert tokens.get("primary", "graph").value != values[0]
    secrets.credentials.clear()
    assert not tokens.ready("primary")
    with pytest.raises(Rejection, match="secret_unavailable"):
        tokens.get("primary", "graph")


def test_short_lived_and_unknown_tokens(manager):
    tokens, fetcher, _, _ = manager
    fetcher.fetch = lambda *args: AccessToken("short", 1002)
    with pytest.raises(Rejection, match="token_lifetime_too_short"):
        tokens.get("primary", "graph")
    with pytest.raises(Rejection, match="profile_denied"):
        tokens.get("unknown", "graph")


def test_file_rotation_and_safe_errors(tmp_path, material):
    path = tmp_path / "credential.json"
    data = json.dumps({"certificate": material.certificate, "private_key": material.private_key})
    path.write_text(data)
    provider = FileSecretProvider()
    first = provider.get(str(path))
    assert material.private_key not in repr(first)
    path.write_text(data + "\n")
    assert provider.get(str(path)).version != first.version
    path.write_text("SECRET-CONTENT")
    with pytest.raises(Rejection, match="secret_invalid") as error:
        provider.get(str(path))
    assert "SECRET" not in str(error.value)
    path.unlink()
    with pytest.raises(Rejection, match="secret_unavailable"):
        provider.get(str(path))


def test_gcp_mocked_sdk_versions_and_errors(material):
    import google_crc32c

    data = json.dumps(
        {"certificate": material.certificate, "private_key": material.private_key}
    ).encode()
    client = Mock()
    client.access_secret_version.return_value = SimpleNamespace(
        name="projects/p/secrets/s/versions/7",
        payload=SimpleNamespace(data=data, data_crc32c=google_crc32c.value(data)),
    )
    provider = GcpSecretProvider(client)
    first = provider.get("projects/p/secrets/s/versions/latest")
    assert first.version.startswith("projects/p/secrets/s/versions/7:")
    client.access_secret_version.assert_called_with(
        request={"name": "projects/p/secrets/s/versions/latest"}, timeout=5, retry=None
    )
    client.access_secret_version.return_value.name = "projects/p/secrets/s/versions/8"
    assert first.version != provider.get("projects/p/secrets/s/versions/latest").version
    client.access_secret_version.return_value.payload.data_crc32c = 0
    with pytest.raises(Rejection):
        provider.get("reference")
    client.access_secret_version.side_effect = RuntimeError("SECRET-provider-details")
    with pytest.raises(Rejection, match="secret_unavailable"):
        provider.get("reference")


def test_bad_certificate_or_mismatched_key_rejected(material, keys):
    from scripts.prepare_local import key_pair, private_pem

    with pytest.raises(Rejection, match="secret_invalid"):
        parse_credential(
            json.dumps(
                {"certificate": material.certificate, "private_key": private_pem(key_pair())}
            ).encode(),
            "v1",
        )
