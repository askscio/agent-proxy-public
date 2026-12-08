"""Render gateway routes, upstream TLS, and the interception listener."""


def gateway_config(
    hosts: list[str],
    certificate_dir: str,
    authz_host: str = "authz:9000",
    upstream_ca: str | None = None,
) -> dict:
    routes = []
    for host in sorted(set(hosts)):
        routes.append(
            {
                "name": host.replace(".", "_") + "_downloads",
                "hostnames": [host],
                "matches": [
                    {
                        "path": {
                            "regex": (
                                r"^/v1\.0/drives/[^/]+/items/[^/]+/" r"(?:versions/[^/]+/)?content$"
                            )
                        },
                        "method": "GET",
                    }
                ],
                "policies": {
                    # Preserve the signed authority instead of the static backend hostname.
                    "urlRewrite": {"authority": "none"},
                    "timeout": {"requestTimeout": "180s", "backendRequestTimeout": "175s"},
                },
                # The relay verifies the original signature/policy before acquiring a credential.
                "backends": [{"host": authz_host}],
            }
        )
        routes.append(
            {
                "name": host.replace(".", "_"),
                "hostnames": [host],
                "policies": {
                    "buffer": {"request": {"maxBytes": 131072, "failureMode": "failClosed"}},
                    "timeout": {"requestTimeout": "3s", "backendRequestTimeout": "2s"},
                    "extAuthz": {
                        "host": authz_host,
                        "failureMode": "deny",
                        "protocol": {
                            "http": {
                                "path": '"/authorize"',
                                "addRequestHeaders": {
                                    ":method": '"POST"',
                                    "content-type": '"application/json"',
                                },
                                "body": (
                                    '{"method": request.method, "authority": request.host, '
                                    '"target": request.pathAndQuery, "headers": request.headers, '
                                    '"body": base64.encode(request.body)}'
                                ),
                                "includeResponseHeaders": ["authorization"],
                            }
                        },
                    },
                    "backendTLS": {
                        "hostname": host,
                        **({"root": upstream_ca} if upstream_ca is not None else {}),
                    },
                    "responseHeaderModifier": {"remove": ["x-glean-agent-proxy-error"]},
                    "transformations": {
                        "response": {
                            "add": {
                                "x-glean-agent-proxy-error": (
                                    "response.code >= 300 && response.code < 400 "
                                    '? "proxy_error" : null'
                                ),
                            },
                            "set": {
                                ":status": "response.code >= 300 && response.code < 400 "
                                "? 502 : response.code",
                            },
                            "remove": ["location"],
                        }
                    },
                },
                "backends": [
                    {
                        "dynamic": {},
                        "policies": {"requestHeaderModifier": {"remove": ["x-agent-signature"]}},
                    }
                ],
            }
        )
    return {
        "config": {"adminAddr": "off", "statsAddr": "off", "readinessAddr": "off"},
        "frontendPolicies": {"accessLog": {"filter": "false"}, "http": {"maxBufferSize": 131072}},
        "binds": [
            {"port": 13002, "tunnelProtocol": "connect", "listeners": []},
            {
                "port": 443,
                "mode": "internal",
                "listeners": [
                    {
                        "protocol": "HTTPS",
                        "tls": {
                            "mode": "dynamicCa",
                            "cert": f"{certificate_dir}/ca.pem",
                            "key": f"{certificate_dir}/ca.key",
                        },
                        "routes": routes,
                    }
                ],
            },
        ],
    }
