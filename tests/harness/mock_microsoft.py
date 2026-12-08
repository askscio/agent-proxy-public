"""Harness-only HTTPS Microsoft/token/hook simulator. Never included in the runtime image."""

import asyncio
import json
import time
from pathlib import Path
from urllib.parse import parse_qs

import jwt
from cryptography import x509
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

app = FastAPI()
ROOT = Path("/fixtures")
state = {
    "upstream": [],
    "token_calls": [],
    "hook_calls": [],
    "issued": [],
    "hook": "allow",
    "token_error": False,
    "redirect": False,
    "download_status": 200,
    "download_redirect": "https://tenant.sharepoint.test/__download__?temporary=download-secret",
    "roles": ["Sites.FullControl.All"],
    "token_delay": 0,
    "upstream_status": 200,
    "subscription": None,
    "subscription_status": 200,
}


@app.get("/__health__")
async def health() -> dict:
    return {"ready": True}


@app.get("/__control__/state")
async def get_state() -> dict:
    return state


@app.post("/__control__/state")
async def update_state(request: Request) -> dict:
    update = await request.json()
    for key in (
        "hook",
        "token_error",
        "redirect",
        "download_redirect",
        "download_status",
        "roles",
        "token_delay",
        "upstream_status",
        "subscription",
        "subscription_status",
    ):
        if key in update:
            state[key] = update[key]
    if update.get("reset"):
        for key in ("upstream", "token_calls", "hook_calls"):
            state[key] = []
    return {"ok": True}


@app.post("/__hook__")
async def hook(request: Request) -> Response:
    state["hook_calls"].append(await request.json())
    mode = state["hook"]
    if mode == "timeout":
        await asyncio.sleep(1)
    if mode == "error":
        return Response(status_code=500)
    if mode == "mutation":
        return JSONResponse({"allow": True, "authorization": "not-permitted"})
    return JSONResponse({"allow": mode != "deny"})


@app.get("/{tenant}/v2.0/.well-known/openid-configuration")
async def discovery(tenant: str) -> dict:
    base = f"https://login.microsoftonline.test/{tenant}/oauth2/v2.0"
    return {
        "authorization_endpoint": base + "/authorize",
        "token_endpoint": base + "/token",
        "issuer": f"https://login.microsoftonline.test/{tenant}/v2.0",
    }


@app.post("/{tenant}/oauth2/v2.0/token")
async def token(tenant: str, request: Request) -> Response:
    fields = parse_qs((await request.body()).decode())
    if state["token_delay"]:
        await asyncio.sleep(state["token_delay"])
    if state["token_error"]:
        return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)
    endpoint = f"https://login.microsoftonline.test/{tenant}/oauth2/v2.0/token"
    valid = False
    for path in (ROOT / "credential.json", ROOT / "rotated_credential.json"):
        material = json.loads(path.read_text())
        public = x509.load_pem_x509_certificate(material["certificate"].encode()).public_key()
        try:
            claims = jwt.decode(
                fields["client_assertion"][0],
                public,
                algorithms=["RS256", "PS256"],
                audience=endpoint,
            )
            valid = claims["iss"] == claims["sub"] == fields["client_id"][0]
        except (jwt.PyJWTError, KeyError):
            continue
        if valid:
            break
    if not valid or fields.get("grant_type") != ["client_credentials"]:
        return JSONResponse({"error": "invalid_client"}, status_code=401)
    scope = fields["scope"][0]
    state["token_calls"].append({"client_id": fields["client_id"][0], "scope": scope})
    value = jwt.encode(
        {
            "aud": scope.removesuffix("/.default"),
            "appid": fields["client_id"][0],
            "roles": state["roles"],
            "exp": int(time.time()) + 3600,
            "serial": len(state["issued"]),
        },
        (ROOT / "server.key").read_text(),
        algorithm="RS256",
    )
    state["issued"].append(value)
    return JSONResponse({"access_token": value, "token_type": "Bearer", "expires_in": 3600})


@app.api_route("/{path:path}", methods=["GET", "POST", "PATCH", "DELETE", "PUT"])
async def upstream(path: str, request: Request) -> Response:
    state["upstream"].append(
        {
            "method": request.method,
            "host": request.headers.get("host"),
            "path": "/" + path,
            "query": str(request.url.query),
            "headers": dict(request.headers),
            "body": (await request.body()).decode(errors="replace"),
        }
    )
    if path == "__download__":
        if request.headers.get("authorization") or request.headers.get("x-agent-signature"):
            return Response(status_code=400)
        if state["download_status"] != 200:
            return Response(
                state["download_redirect"],
                status_code=state["download_status"],
                headers={"Retry-After": "37"} if state["download_status"] == 429 else {},
            )
        payload = b"disposable-download-content"
        end = int(request.headers["range"][8:]) if "range" in request.headers else len(payload) - 1
        return Response(
            payload[: end + 1],
            status_code=206 if "range" in request.headers else 200,
            media_type="application/octet-stream",
            headers={"Content-Range": f"bytes 0-{min(end, len(payload) - 1)}/{len(payload)}"},
        )
    if state["redirect"]:
        return Response(status_code=302, headers={"Location": "https://evil.test/stolen"})
    try:
        claims = jwt.decode(
            request.headers["authorization"].removeprefix("Bearer "),
            options={"verify_signature": False},
        )
    except (KeyError, jwt.PyJWTError):
        return Response(status_code=401)
    if claims["aud"] != "https://" + request.headers["host"]:
        return Response(status_code=401)
    if request.method == "GET" and path.startswith("v1.0/drives/") and path.endswith("/content"):
        if state["upstream_status"] != 200:
            return Response(
                status_code=state["upstream_status"], headers={"x-glean-agent-proxy-error": "spoof"}
            )
        return Response(status_code=302, headers={"Location": state["download_redirect"]})
    if request.method == "GET" and path.startswith("v1.0/subscriptions/"):
        return JSONResponse(state["subscription"], status_code=state["subscription_status"])
    return JSONResponse(
        {
            "id": "site-id",
            "webUrl": "https://tenant.sharepoint.test/sites/demo",
            "appid": claims["appid"],
        },
        status_code=state["upstream_status"],
        headers={"x-glean-agent-proxy-error": "spoofed-upstream-value"},
    )
