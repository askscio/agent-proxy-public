from datetime import UTC, datetime
from unittest.mock import Mock

from agent_proxy.aws_credentials import EcsRoleCredentials


def test_ecs_refresh_checks_again_before_short_lived_credentials_expire(monkeypatch):
    clock = Mock(return_value=100.0)
    role = EcsRoleCredentials("/task-role", clock)
    fetch_times = []

    def fetch(_fetcher, _uri):
        fetch_times.append(clock.return_value)
        token, expiry = ("initial", 105) if len(fetch_times) == 1 else ("renewed", 3600)
        return {
            "AccessKeyId": "test-access-key",
            "SecretAccessKey": "test-secret-key",
            "Token": token,
            "Expiration": datetime.fromtimestamp(expiry, UTC).isoformat(),
        }

    def wait(seconds):
        clock.return_value += seconds

    monkeypatch.setattr("agent_proxy.aws_credentials.ContainerMetadataFetcher.retrieve_uri", fetch)
    stop = Mock()
    stop.is_set.side_effect = [False, False, True]
    stop.wait.side_effect = wait
    role.run(stop)

    assert len(fetch_times) == 2
    assert 100 < fetch_times[1] < 105
    assert role.get_frozen_credentials().token == "renewed"
