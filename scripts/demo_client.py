"""Exercise the installed signing CLI and the real gateway using disposable fixtures."""

import json
import ssl
import subprocess
import time
from pathlib import Path

import httpx


def main():
    context = ssl.create_default_context(cafile="/fixtures/ca.pem")
    for _ in range(100):
        try:
            with httpx.Client(trust_env=False, timeout=1) as client:
                client.get("http://authz:9000/healthz").raise_for_status()
            break
        except httpx.HTTPError:
            time.sleep(0.2)
    else:
        raise SystemExit("Services did not become ready")
    with httpx.Client(proxy="http://gateway:13002", verify=context, trust_env=False) as client:
        for target, expected in [
            ("/v1.0/sites/site-id?$select=id,webUrl", 200),
            ("/v1.0/subscriptions", 403),
        ]:
            url = "https://graph.microsoft.test" + target
            headers = json.loads(
                subprocess.check_output(
                    [
                        "agent-proxy-sign",
                        url,
                        "--key",
                        "/fixtures/signer.key",
                        "--profile",
                        "primary",
                    ],
                    text=True,
                )
            )
            response = client.get(url, headers=headers)
            print(f"GET {target}: {response.status_code} (expected {expected})")
            if response.status_code != expected:
                raise SystemExit("Demo failed")
    with httpx.Client(verify=context, trust_env=False) as client:
        observed = client.get("https://mock/__control__/state").json()
    Path("/fixtures/leak_markers.json").write_text(json.dumps(observed["issued"]))
    assert len(observed["upstream"]) == 1, "Denied request must not reach upstream"
    print("PASS: signing CLI, approved read, and policy denial with zero extra upstream calls")


if __name__ == "__main__":
    main()
