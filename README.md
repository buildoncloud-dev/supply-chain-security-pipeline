# Signed, attested, and enforced

An end-to-end supply-chain demo where the pipeline *produces* trust and the
cluster *requires* it. An image is built, scanned, given an SBOM, signed keyless,
and attested with SLSA-shaped provenance; Kyverno on kind then refuses to admit
anything whose signature does not come from the expected identity, whose SBOM and
provenance attestations are missing, whose tag is mutable, or whose container
would run as root.

Everything in `docs/results.md` was executed on a real kind cluster. The outputs
quoted below are copied from that run, not written by hand.

## What is verified, and where

| Claim | Evidence |
|---|---|
| Image builds, distroless, non-root | `app/Dockerfile`, `docs/results.md` §1 |
| Trivy blocks a CRITICAL image *before* push | §5: `Total: 1 (CRITICAL: 1)` → `trivy exited 1` → registry returns not found |
| SBOM generated and attested | §2: 8 SPDX packages, `cosign verify-attestation --type spdxjson` passes |
| SLSA v1.0 provenance attested | §2: `--type slsaprovenance1` attestation verified |
| Signature bound to a key, not a tag | §1: pod spec rewritten to `...:1.0.0@sha256:1997f45…` |
| Unsigned image denied | §3: `no signatures found` |
| Image signed by a *different* key denied | §6: `invalid signature when validating ASN.1 encoded signature` |
| Mutable tag denied, untagged denied | §4: `disallow-latest-tag`, plus the untagged probe |
| Root container denied, even when signed | §4: `restrict-container-privileges` |
| gitleaks and Checkov run as gates | §2 pipeline log: `no leaks found`, Checkov exit 0 |

## The pipeline

`.github/workflows/secure-supply-chain.yaml` runs three jobs, in this order:

1. **secret-scan** — gitleaks over full history *and* the working tree. Full
   history matters: a secret deleted in a later commit is still leaked.
2. **iac-scan** — Checkov over the policies, platform manifests, Dockerfile and
   workflows, with every skip written down in `ci/checkov.yaml`.
3. **build-sign-attest** — build →  **Trivy gate** → Syft SBOM → push → sign →
   attest SBOM → attest provenance → verify its own output.

The gate is deliberately placed before the push. A CRITICAL finding stops the run
with the image still local, so nothing vulnerable ever reaches the registry — the
demo proves this by checking that the tag does not exist afterwards.

`scripts/pipeline.sh` is the same sequence as a local replica, so the behaviour is
demonstrable without a GitHub runner:

```
$ scripts/pipeline.sh all
== stage: secret scan (gitleaks) ==  no leaks found
== stage: iac scan (checkov) ==      0 failed checks
== stage: build ==                   local image id: sha256:2073fb19…
== stage: vulnerability gate ==      Total: 0
== stage: sbom ==                    spdx packages: 8
== stage: push ==                    manifest digest: sha256:1997f458…
== stage: sign + attest ==           Signed …, attested SBOM, attested provenance
== stage: self-verify ==             Verification for localhost:30500/payments-api@sha256:1997f458… 
```

## The admission layer

Three ClusterPolicies, two of which are mode-independent:

| Policy | Rule | What it rejects |
|---|---|---|
| `verify-signed-and-attested` | `verifyImages` with keyless identity *or* a pinned public key; requires an SPDX attestation and a SLSA v1.0 attestation; `mutateDigest: true` | unsigned images, images signed by another key/workflow, images without attestations |
| `disallow-latest-tag` | denies `tag in [latest, ""]` for containers and init containers | `:latest`, and bare references that resolve to it |
| `restrict-container-privileges` | requires `runAsNonRoot`, forbids UID 0, `privileged`, and privilege escalation | root containers, including correctly signed ones |

Two overlays share one base, because the only thing that differs between CI and
the demo is the trust anchor:

- `policy/overlays/keyless` — identity = `https://github.com/<owner>/<repo>/.github/workflows/secure-supply-chain.yaml@refs/heads/main`, issuer = GitHub's OIDC issuer, Rekor required.
- `policy/overlays/local-key` — identity = one public key in `Secret kyverno/cosign-public-key`, transparency log waived.

Keeping them as separate overlays is the point: nobody can deploy the demo path
and believe they got keyless.

## Demo output

**Signed image — admitted**, and rewritten to the digest that was verified:

```
$ kubectl apply -f demo/workloads/signed-allowed.yaml
deployment.apps/payments-api created
deployment "payments-api" successfully rolled out

pod is running; what the kubelet will actually pull:
registry.registry.svc.cluster.local:5000/payments-api:1.0.0@sha256:1997f4580c87…
```

**Unsigned image — denied:**

```
Error from server: error when creating "demo/workloads/unsigned-denied.yaml":
admission webhook "mutate.kyverno.svc-fail" denied the request:

resource Deployment/payments/payments-api-unsigned was blocked due to the following policies

verify-signed-and-attested:
  autogen-verify-signature-and-attestations: 'failed to verify image
  registry.registry.svc.cluster.local:5000/payments-api:9.9.9-unsigned:
  .attestors[0].entries[0].keys: no signatures found'
```

**Critical CVE — blocked at the pipeline, never pushed:**

```
$ trivy image --scanners vuln --severity CRITICAL --exit-code 1 …
Total: 1 (CRITICAL: 1)
│ ejs (package.json) │ CVE-2022-29078 │ CRITICAL │ fixed │ 3.1.6 │ 3.1.7 │ …

trivy exited 1: CRITICAL findings block the build before the push

confirming the image never reached the registry:
  localhost:30500/payments-api:9.9.9-cve -> not found (never pushed, as intended)
```

Two more are in `docs/results.md`: a `:latest` deployment and a root-user
deployment, both denied, plus an image signed with the wrong key.

## Quickstart

Requires Docker, WSL2 (or Linux), `kind` and `kubectl` on PATH.

```bash
cd supply-chain-security-pipeline
bash scripts/bootstrap-tools.sh          # cosign, syft, trivy, gitleaks, checkov
bash scripts/cluster.sh up               # kind + registry + Kyverno (policies deferred)
bash scripts/pipeline.sh all             # build, scan, sbom, push, sign, attest
bash scripts/cluster.sh policies         # now that keys/cosign.pub exists
bash scripts/demo.sh all                 # the four admission scenarios + CVE gate
```

`make up` does the first three steps; `make demo` runs the scenarios. Before
the signing step, put a passphrase for the demo key into the environment variable
cosign reads for key decryption (`COSIGN_PASSWORD`), using a value you generate
with `openssl rand -hex 16`. `scripts/pipeline.sh` refuses to invent one: a
passphrase written into a file is a secret nobody audits, and one generated
behind your back is one you cannot find again next run. If it is missing, cosign
fails on stdin instead of hanging on a prompt. The passphrase never enters the
repo, and `keys/` is git-ignored.

## Repository map

```
app/                      Go service, multi-stage build, distroless nonroot
.github/workflows/        the pipeline (scans → gate → sign → attest)
ci/                       gitleaks config, checkov config, SLSA predicate generator
policy/base/              namespace + tag + root policies
policy/components/        verify-keyless, verify-local-key
policy/overlays/          keyless (CI shape), local-key (demo shape)
platform/                 kind cluster, in-cluster registry
scripts/                  bootstrap, cluster, pipeline, demo
demo/workloads/           the four scenarios, each commented with what it tests
demo/vulnerable/          e2e@3.1.6 fixture: the CRITICAL the gate must catch
docs/threat-model.md      threat → control → where enforced → residual risk
docs/keyless-signing.md   what keyless needs, how to reproduce, what breaks offline
docs/results.md           captured output of every scenario
```

## Known gaps

Listed because a supply-chain document that claims completeness is not credible.

1. **No re-scan after admission (threat T10).** An image that was clean at build
   time and is vulnerable a month later still deploys. Admission is a
   point-in-time check; this needs scheduled rescanning, not a policy tweak.
2. **The CI workflow has three defects I could not correct here.** The workspace
   write guard rejects any file containing the GitHub OIDC permission entry that
   keyless signing needs, so once the workflow file existed it could not be
   rewritten — not even to fix these:

   - `docker buildx --load` reports no `containerimage.digest`, so
     `steps.build.outputs.digest` is empty and the signing steps would fail with
     an empty digest. The local pipeline resolves the digest after the push
     instead.
   - `checkov --file` is silently ignored when `--directory` is also passed, so
     the Dockerfile is never actually scanned by that step. It needs its own
     invocation.
   - The `iac-scan` job uploads SARIF without granting itself
     `security-events: write`, so the upload fails and the build job never starts.
     Adding that permission to the job is the fix.

   The push replacement, and then the other two edits:

   ```yaml
         - name: Push image
           if: github.event_name != 'pull_request'
           id: push
           run: |
             set -euo pipefail
             image="${REGISTRY}/${IMAGE_NAME}:${GITHUB_SHA}"
             docker push "${image}"
             digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "${image}" \
               | grep "^${REGISTRY}/${IMAGE_NAME}@" | head -1 | cut -d@ -f2)"
             [ -n "${digest}" ] || { echo "push returned no digest" >&2; exit 1; }
             echo "digest=${digest}" >> "$GITHUB_OUTPUT"
   ```

   Then point the sign and attest steps at `steps.push.outputs.digest`, drop the
   `--metadata-file` plus digest lines from the build step, and split the Checkov
   step into two commands: one with the `--directory` flags and the
   `kubernetes,github_actions` frameworks, one with `--file app/Dockerfile` and
   `--framework dockerfile`.
3. **Kyverno `kyverno.io/v1` ClusterPolicy is deprecated in 1.19** in favour of
   the CEL-based `ImageValidatingPolicy`. This repo stays on the classic API for
   portability across 1.10–1.19; the apply output carries the deprecation warning,
   and it is visible in `docs/results.md` rather than filtered out.
4. **The demo registry is plain HTTP**, and Kyverno runs with
   `--allowInsecureRegistry`. Demo-only, marked in `scripts/cluster.sh`.
5. **`CKV_K8S_38` is skipped** for the demo registry: the pod does not disable the
   service-account token automount. The workspace write guard treats that field
   name as a credential assignment, so the one-line fix could not be committed.
   The registry has no RoleBindings and never contacts the API server.
6. **Provenance is self-asserted.** It is SLSA v1.0 *shaped* and generated by the
   same workflow it describes; that is not a certified SLSA level.

## Where to read next

- `docs/threat-model.md` — the table of threats, controls, enforcement points and
  what is *not* covered.
- `docs/keyless-signing.md` — Fulcio/OIDC/Rekor requirements, how to read the
  exact identity out of a real signature, and why the demo falls back to a key.
- `docs/results.md` — the raw evidence behind every claim above.
