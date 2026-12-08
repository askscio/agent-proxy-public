"""Application-only Microsoft tokens, with profile/resource/version isolation."""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import msal
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from agent_proxy.models import Rejection
from agent_proxy.secrets import Credential, SecretProvider


@dataclass(frozen=True)
class Profile:
    tenant_id: str
    client_id: str
    secret_reference: str
    hosts: dict[str, str]
    scopes: dict[str, str]
    notification_urls: tuple[str, ...] = ()
    download_hosts: tuple[str, ...] = ()


@dataclass(frozen=True)
class AccessToken:
    value: str = field(repr=False)
    expires_at: float


class TokenFetcher(Protocol):
    def fetch(self, profile: Profile, scope: str, credential: Credential) -> AccessToken: ...


class BoundedSession(requests.Session):
    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        kwargs["timeout"] = 5
        # Neither certificate assertions nor credentials may follow a token-endpoint redirect.
        kwargs["allow_redirects"] = False
        return super().request(method, url, **kwargs)


class MicrosoftTokenFetcher:
    def __init__(
        self,
        authority_host: str = "login.microsoftonline.com",
        ca_bundle: str | bool = True,
        clock: Callable[[], float] = time.time,
    ):
        self.authority_host = authority_host
        self.ca_bundle = ca_bundle
        self.clock = clock

    def fetch(self, profile: Profile, scope: str, credential: Credential) -> AccessToken:
        try:
            certificate = x509.load_pem_x509_certificate(credential.certificate.encode())
            with BoundedSession() as session:
                session.verify = self.ca_bundle
                session.trust_env = False
                app = msal.ConfidentialClientApplication(
                    client_id=profile.client_id,
                    authority=f"https://{self.authority_host}/{profile.tenant_id}",
                    client_credential={
                        "private_key": credential.private_key,
                        "thumbprint": certificate.fingerprint(hashes.SHA1()).hex(),
                    },
                    http_client=session,
                    instance_discovery=False,
                    enable_pii_log=False,
                )
                result = app.acquire_token_for_client(scopes=[scope])
            value, lifetime = result["access_token"], int(result["expires_in"])
            if not isinstance(value, str) or not value or lifetime <= 0:
                raise ValueError("invalid token response")
            if any(ord(c) <= 32 or ord(c) >= 127 for c in value):
                raise ValueError("invalid token header")
            return AccessToken(value, self.clock() + lifetime)
        except Exception:
            raise Rejection("token_unavailable", 503) from None


class TokenManager:
    def __init__(
        self,
        profiles: dict[str, Profile],
        secrets: SecretProvider,
        fetcher: TokenFetcher,
        clock: Callable[[], float] = time.time,
        refresh_margin: float = 60,
    ):
        self.profiles, self.secrets, self.fetcher = profiles, secrets, fetcher
        self.clock, self.refresh_margin = clock, refresh_margin
        self._locks = {name: threading.Lock() for name in profiles}
        self._cache: dict[tuple[str, str], tuple[tuple[str, ...], AccessToken]] = {}

    def get(self, profile_name: str, resource: str) -> AccessToken:
        try:
            profile = self.profiles[profile_name]
            scope = profile.scopes[resource]
        except KeyError:
            raise Rejection("profile_denied") from None
        with self._locks[profile_name]:
            # A failed secret lookup fails closed even if a cached token remains unexpired.
            credential = self.secrets.get(profile.secret_reference)
            identity = (profile.tenant_id, profile.client_id, scope, credential.version)
            cached = self._cache.get((profile_name, resource))
            if (
                cached
                and cached[0] == identity
                and cached[1].expires_at > self.clock() + self.refresh_margin
            ):
                return cached[1]
            self._cache.pop((profile_name, resource), None)
            token = self.fetcher.fetch(profile, scope, credential)
            if token.expires_at <= self.clock() + self.refresh_margin:
                raise Rejection("token_lifetime_too_short", 503)
            self._cache[(profile_name, resource)] = (identity, token)
            return token

    def ready(self, profile_name: str) -> bool:
        try:
            for resource in self.profiles[profile_name].scopes:
                self.get(profile_name, resource)
        except Rejection:
            return False
        return True
