#!/usr/bin/env python3
"""Generate a SLSA v1.0 provenance predicate for `cosign attest --type slsaprovenance1`.

cosign wraps whatever this prints in an in-toto statement, so the output is the
`predicate` body only -- not a full statement.

The script reads GitHub Actions' environment when it is present and degrades to
explicit defaults when it is not, which is what lets the same command run in CI
and in the local pipeline replica.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
from pathlib import Path

BUILD_TYPE = (
    "https://github.com/example/supply-chain-security-pipeline/"
    "buildtype/docker-buildx@v1"
)


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default) or default


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def split_digest(value: str) -> dict[str, str]:
    """Turn 'sha256:abc...' into the SLSA digest object {'sha256': 'abc...'}."""
    if ":" not in value:
        raise SystemExit(f"digest must be algorithm:hex, got {value!r}")
    algorithm, hexdigest = value.split(":", 1)
    return {algorithm: hexdigest}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="image repository, no tag")
    parser.add_argument("--digest", required=True, help="image digest, sha256:...")
    parser.add_argument("--output", required=True, help="path to write the predicate")
    parser.add_argument("--sbom", default="sbom.spdx.json", help="SBOM to record as a byproduct")
    parser.add_argument("--dockerfile", default="app/Dockerfile")
    parser.add_argument("--tag", default="", help="human-facing tag that pointed at the digest")
    args = parser.parse_args()

    server = env("GITHUB_SERVER_URL", "https://github.com")
    repository = env("GITHUB_REPOSITORY", "example/supply-chain-security-pipeline")
    sha = env("GITHUB_SHA", "unknown")
    ref = env("GITHUB_REF", "refs/heads/main")
    workflow_ref = env(
        "GITHUB_WORKFLOW_REF",
        f"{repository}/.github/workflows/secure-supply-chain.yaml@{ref}",
    )
    run_id = env("GITHUB_RUN_ID", "local")
    run_attempt = env("GITHUB_RUN_ATTEMPT", "1")

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    started = env("BUILD_STARTED_ON") or (now - datetime.timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    finished = now.isoformat().replace("+00:00", "Z")

    source_uri = f"git+{server}/{repository}"
    byproducts = []
    for name in (args.sbom, "trivy-image.cdx.json"):
        digest = sha256_file(Path(name))
        if digest:
            byproducts.append({"name": name, "digest": {"sha256": digest}})

    predicate = {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {
                "source": {
                    "uri": source_uri,
                    "digest": {"gitCommit": sha},
                    "ref": ref,
                },
                "image": {
                    "repository": args.image,
                    "tag": args.tag or sha,
                    "digest": args.digest,
                },
                "buildConfig": {
                    "dockerfile": args.dockerfile,
                    # Anything that changes the output must be recorded here,
                    # otherwise the attestation describes a different build.
                    "buildArgs": ["VERSION", "COMMIT", "BUILD_DATE"],
                    "platform": "linux/amd64",
                    "buildxProvenance": False,
                },
            },
            "internalParameters": {
                "github": {
                    "eventName": env("GITHUB_EVENT_NAME", "workflow_dispatch"),
                    "runner": env("RUNNER_OS", "Linux"),
                    "runnerImage": env("ImageOS", "local"),
                    "workflow": workflow_ref,
                    "runId": run_id,
                    "runAttempt": run_attempt,
                }
            },
            "resolvedDependencies": [
                {
                    "uri": source_uri,
                    "digest": {"gitCommit": sha},
                    "name": ref,
                },
                {
                    # The SBOM is a resolved dependency, not just a byproduct:
                    # admission control verifies its attestation separately.
                    "uri": f"{args.image}@sha256:sbom",
                    "digest": {"sha256": sha256_file(Path(args.sbom)) or "unavailable"},
                    "name": args.sbom,
                },
            ],
        },
        "runDetails": {
            "builder": {
                "id": workflow_ref,
                "version": {"cosign": env("COSIGN_VERSION", "v2.6.5")},
            },
            "metadata": {
                "invocationId": f"{server}/{repository}/actions/runs/{run_id}/attempts/{run_attempt}",
                "startedOn": started,
                "finishedOn": finished,
            },
            "byproducts": byproducts,
        },
    }

    Path(args.output).write_text(json.dumps(predicate, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.output} ({len(json.dumps(predicate))} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
