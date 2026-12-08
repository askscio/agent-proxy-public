"""Versioned Microsoft credentials. No provider returns raw data in its exception text."""

import asyncio
import hashlib
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event, Thread
from typing import Protocol

import boto3
import google_crc32c
from botocore.config import Config
from botocore.credentials import ContainerProvider
from botocore.session import Session
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from google.cloud import secretmanager

from agent_proxy.aws_credentials import EcsRoleCredentials
from agent_proxy.models import Rejection, strict_json


@dataclass(frozen=True)
class Credential:
    version: str
    certificate: str = field(repr=False)
    private_key: str = field(repr=False)


class SecretProvider(Protocol):
    def get(self, reference: str) -> Credential: ...


def parse_credential(data: bytes, version: str) -> Credential:
    try:
        if len(data) > 65536:
            raise ValueError("secret too large")
        payload = strict_json(data)
        if set(payload) != {"certificate", "private_key"}:
            raise ValueError("secret shape")
        cert = x509.load_pem_x509_certificate(payload["certificate"].encode())
        key = serialization.load_pem_private_key(payload["private_key"].encode(), password=None)
        fmt = serialization.PublicFormat.SubjectPublicKeyInfo
        if cert.public_key().public_bytes(
            serialization.Encoding.DER, fmt
        ) != key.public_key().public_bytes(serialization.Encoding.DER, fmt):
            raise ValueError("certificate and key mismatch")
        return Credential(version, payload["certificate"], payload["private_key"])
    except Exception:
        raise Rejection("secret_invalid", 503) from None


class FileSecretProvider:
    """Development-only adapter. Re-read on each lookup so rotation invalidates cached tokens."""

    def get(self, reference: str) -> Credential:
        try:
            with Path(reference).open("rb") as source:
                data = source.read(65537)
        except OSError:
            raise Rejection("secret_unavailable", 503) from None
        return parse_credential(data, hashlib.sha256(data).hexdigest())


class GcpSecretProvider:
    def __init__(self, client: secretmanager.SecretManagerServiceClient | None = None):
        self.client = client or secretmanager.SecretManagerServiceClient()

    def get(self, reference: str) -> Credential:
        try:
            response = self.client.access_secret_version(
                request={"name": reference}, timeout=5, retry=None
            )
            data = bytes(response.payload.data)
            if google_crc32c.value(data) != response.payload.data_crc32c:
                raise ValueError("secret checksum mismatch")
            version = response.name + ":" + hashlib.sha256(data).hexdigest()
        except Exception:
            raise Rejection("secret_unavailable", 503) from None
        return parse_credential(data, version)


class AwsSecretProvider:
    def __init__(self) -> None:
        config = Config(connect_timeout=1, read_timeout=1, retries={"total_max_attempts": 1})
        self._ecs_credentials: EcsRoleCredentials | None = None
        relative_uri = os.environ.get(ContainerProvider.ENV_VAR)
        if relative_uri and not (
            ContainerProvider.ENV_VAR_AUTH_TOKEN in os.environ
            or ContainerProvider.ENV_VAR_AUTH_TOKEN_FILE in os.environ
        ):
            session = Session()
            resolver = session.get_component("credential_provider")
            credentials = EcsRoleCredentials(relative_uri)
            resolver.insert_before(ContainerProvider.METHOD, credentials)
            if session.get_credentials() is credentials:
                self._ecs_credentials = credentials
            self.client = boto3.Session(botocore_session=session).client(
                "secretsmanager", config=config
            )
        else:
            self.client = boto3.client("secretsmanager", config=config)

    @asynccontextmanager
    async def refresh_ecs_role(self) -> AsyncIterator[None]:
        if self._ecs_credentials is None:
            yield
            return
        stop = Event()
        worker = Thread(
            target=self._ecs_credentials.run, args=(stop,), name="ecs-role-refresh", daemon=True
        )
        worker.start()
        try:
            yield
        finally:
            stop.set()
            # Metadata I/O can still be in progress when the service shuts down.
            await asyncio.to_thread(worker.join, timeout=1)

    def get(self, reference: str) -> Credential:
        try:
            response = self.client.get_secret_value(SecretId=reference, VersionStage="AWSCURRENT")
        except Exception:
            raise Rejection("secret_unavailable", 503) from None

        data = response.get("SecretString")
        version = response.get("VersionId")
        if not isinstance(data, str) or not isinstance(version, str) or not version:
            raise Rejection("secret_invalid", 503)
        try:
            encoded = data.encode("utf-8")
        except UnicodeError:
            raise Rejection("secret_invalid", 503) from None
        return parse_credential(encoded, version)


class FakeSecretProvider:
    def __init__(self, credentials: dict[str, Credential]):
        self.credentials = credentials

    def get(self, reference: str) -> Credential:
        try:
            return self.credentials[reference]
        except KeyError:
            raise Rejection("secret_unavailable", 503) from None
