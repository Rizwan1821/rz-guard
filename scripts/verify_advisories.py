"""Compare shipped offline rules with reviewed GitHub advisories. Accepts no project inputs."""
import json
import os
import re
from urllib.request import Request, urlopen

from guard.rules import PINS, REFERENCES, RULES


def verify(package, record):
    rule, fixed = PINS[package]
    advisory = REFERENCES[rule].split("/")[-1]
    if (record["ghsa_id"] != advisory or record["type"] != "reviewed"
            or record["withdrawn_at"] is not None or record["severity"].lower() != RULES[rule][0].lower()):
        raise ValueError(f"Review status or severity changed for {rule}")
    applicable = [item for item in record["vulnerabilities"]
                  if item["package"]["ecosystem"] == "pip" and item["package"]["name"].lower() == package]
    if len(applicable) != 1:
        raise ValueError(f"Review affected package ranges for {rule}")
    item = applicable[0]
    version = item["first_patched_version"]
    if (not version or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", version)
            or item["vulnerable_version_range"].strip() != "< " + version
            or (tuple(map(int, version.split("."))) + (0, 0))[:3] != fixed):
        raise ValueError(f"Review changed fix or affected range for {rule}")


def advisory_request(advisory):
    if not re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", advisory):
        raise ValueError("Invalid advisory ID")
    request = Request("https://api.github.com/advisories/" + advisory)
    token = os.environ.get("GUARD_ADVISORY_TOKEN")
    if token:
        request.add_unredirected_header("Authorization", "Bearer " + token)
    return request


def main():
    for package, (rule, _) in PINS.items():
        advisory = REFERENCES[rule].split("/")[-1]
        request = advisory_request(advisory)
        with urlopen(request, timeout=20) as response:
            if response.url != request.full_url:
                raise ValueError("Unexpected advisory endpoint")
            body = response.read(262145)
            if len(body) > 262144:
                raise ValueError("Oversized advisory response")
        verify(package, json.loads(body))
        print(f"{rule} matches {advisory}")


if __name__ == "__main__":
    main()
