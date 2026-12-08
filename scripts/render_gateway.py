"""Generate gateway config from the same explicit host inventory the policy service uses."""

import argparse
from pathlib import Path

import yaml

from agent_proxy.gateway_config import gateway_config


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--service-config", type=Path, required=True)
    parser.add_argument("--certificates", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--upstream-ca", help="Harness-only override; default uses public roots")
    args = parser.parse_args()
    service = yaml.safe_load(args.service_config.read_text())
    hosts = [host for profile in service["profiles"].values() for host in profile["hosts"]]
    args.output.write_text(
        yaml.safe_dump(
            gateway_config(
                hosts,
                args.certificates,
                upstream_ca=args.upstream_ca,
            ),
            sort_keys=False,
        )
    )


if __name__ == "__main__":
    main()
