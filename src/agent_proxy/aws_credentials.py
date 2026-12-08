"""Keep ECS task-role credential retrieval off the Secrets Manager signing path."""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from threading import Event

from botocore.credentials import ContainerProvider, CredentialProvider, ReadOnlyCredentials
from botocore.exceptions import NoCredentialsError
from botocore.utils import ContainerMetadataFetcher

logger = logging.getLogger(__name__)

_REFRESH_MARGIN = 15 * 60
_CHECK_INTERVAL = 30
_MIN_RETRY_INTERVAL = 1


@dataclass(frozen=True)
class _Snapshot:
    expires_at: float
    credentials: ReadOnlyCredentials = field(repr=False)


class EcsRoleCredentials(CredentialProvider):
    METHOD = "agent-proxy-ecs-role"
    method = ContainerProvider.METHOD

    def __init__(self, relative_uri: str, clock: Callable[[], float] = time.time) -> None:
        self._relative_uri = relative_uri
        self._clock = clock
        self._fetcher = ContainerMetadataFetcher()
        self._snapshot: _Snapshot | None = None

    def load(self) -> "EcsRoleCredentials":
        if not self._relative_uri.startswith("/"):
            raise ValueError("invalid ECS task-role credential URI")
        return self

    def get_frozen_credentials(self) -> ReadOnlyCredentials:
        snapshot = self._snapshot
        if snapshot is None or snapshot.expires_at <= self._clock():
            raise NoCredentialsError()
        return snapshot.credentials

    def get_deferred_property(self, name: str) -> Callable[[], str | None]:
        # Botocore can resolve account-specific endpoints before signing.
        def get_property() -> str | None:
            try:
                return getattr(self.get_frozen_credentials(), name, None)
            except NoCredentialsError:
                return None

        return get_property

    def run(self, stop: Event) -> None:
        while not stop.is_set():
            snapshot = self._snapshot
            if snapshot is None or snapshot.expires_at - self._clock() <= _REFRESH_MARGIN:
                try:
                    self._snapshot = self._fetch_snapshot()
                except Exception:
                    # The AWS SDK's metadata error can include the response body.
                    logger.warning('{"event":"ecs_role_refresh_failed"}')

            # Check again before expiration when possible, with a floor to avoid spinning.
            snapshot = self._snapshot
            remaining = snapshot.expires_at - self._clock() if snapshot else 0
            stop.wait(min(_CHECK_INTERVAL, max(_MIN_RETRY_INTERVAL, remaining / 2)))

    def _fetch_snapshot(self) -> _Snapshot:
        metadata = self._fetcher.retrieve_uri(self._relative_uri)
        expiration = datetime.fromisoformat(metadata["Expiration"])
        if expiration.tzinfo is None or expiration.timestamp() <= self._clock():
            raise ValueError("invalid task-role expiration")
        fields = (metadata["AccessKeyId"], metadata["SecretAccessKey"], metadata["Token"])
        if any(not isinstance(value, str) or not value for value in fields):
            raise ValueError("invalid task-role credentials")
        credentials = ReadOnlyCredentials(*fields, account_id=metadata.get("AccountId"))
        return _Snapshot(expiration.timestamp(), credentials)
