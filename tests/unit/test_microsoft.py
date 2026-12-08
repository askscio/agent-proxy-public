import json
from urllib.parse import parse_qs

import jwt
import pytest
import requests
from cryptography import x509

from agent_proxy.models import Rejection
from agent_proxy.tokens import MicrosoftTokenFetcher, Profile

PROFILE = Profile(
    "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "secret", {}, {}
)


@pytest.mark.parametrize("mode", ["jwt", "opaque", "failure", "redirect", "header_injection"])
def test_real_msal_controlled_http_responses(material, monkeypatch, mode):
    public_key = x509.load_pem_x509_certificate(material.certificate.encode()).public_key()
    endpoint = f"https://login.microsoftonline.com/{PROFILE.tenant_id}/oauth2/v2.0/token"
    observed = []

    def send(session, request, **kwargs):
        assert kwargs["timeout"] == 5
        assert kwargs["allow_redirects"] is False
        assert session.verify is True
        observed.append(request.url)
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        if request.method == "GET":
            value = {
                "authorization_endpoint": endpoint.replace("/token", "/authorize"),
                "token_endpoint": endpoint,
                "issuer": "https://login.microsoftonline.com",
            }
        else:
            assert request.url == endpoint
            fields = parse_qs(request.body)
            claims = jwt.decode(
                fields["client_assertion"][0], public_key, algorithms=["RS256"], audience=endpoint
            )
            assert claims["iss"] == claims["sub"] == PROFILE.client_id
            assert fields["scope"] == ["https://graph.microsoft.com/.default"]
            token = jwt.encode(
                {"roles": ["Sites.Selected"]}, material.private_key, algorithm="RS256"
            )
            if mode == "opaque":
                token = "opaque-token"
            if mode == "header_injection":
                token = "token\r\nInjected: yes"
            value = {"access_token": token, "expires_in": 3600}
            if mode in ("failure", "redirect"):
                response.status_code = 401 if mode == "failure" else 302
                value = {"error": "invalid_client", "error_description": "SECRET-error-detail"}
                response.headers["Location"] = "https://evil.test/token"
        response._content = json.dumps(value).encode()
        response.headers["content-type"] = "application/json"
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    fetcher = MicrosoftTokenFetcher(clock=lambda: 1000)
    if mode in ("failure", "redirect", "header_injection"):
        with pytest.raises(Rejection, match="token_unavailable") as error:
            fetcher.fetch(PROFILE, "https://graph.microsoft.com/.default", material)
        assert "SECRET" not in str(error.value)
    else:
        token = fetcher.fetch(PROFILE, "https://graph.microsoft.com/.default", material)
        assert token.expires_at == 4600
        assert token.value == (
            "opaque-token"
            if mode == "opaque"
            else jwt.encode({"roles": ["Sites.Selected"]}, material.private_key, algorithm="RS256")
        )
        assert token.value not in repr(token)
    assert all("evil.test" not in url for url in observed)
