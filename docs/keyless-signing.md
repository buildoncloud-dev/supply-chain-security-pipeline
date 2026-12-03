# Keyless signing: what it requires, and how to reproduce it

Keyless signing removes the long-lived private key. Instead of a key you store and
rotate, cosign obtains a certificate that says *"this workload, running here, at
this moment, signed this digest"*, and proves it by exchanging a short-lived
workload identity token for a short-lived certificate.

The trade is explicit: you stop protecting a key, and start protecting an
identity. If an attacker can run the workflow on the trusted ref, they can sign —
so branch protection and workflow permissions become the security boundary.

## What has to exist for keyless to work

| Requirement | Why | Where it comes from in this repo |
|---|---|---|
| An OIDC identity provider that issues workload tokens | The signer must be able to prove *which* workload it is, without a secret | GitHub Actions, via `permissions: id-token: write` in the `build-sign-attest` job |
| A certificate authority that will sign a cert for that token | Normally nobody signs a CSR just because you asked; Fulcio verifies the OIDC token first | Fulcio, reached by cosign at sign time |
| A transparency log | A signature you cannot prove was publicly logged can be back-dated or hidden | Rekor; `ignoreTlog` is false in the keyless policy |
| Sigstore's trust root (TUF) | Verification needs the CA and log public keys, distributed in a way that resists substitution | cosign fetches `https://tuf-repo-cdn.sigstore.dev` on first use and caches it under `~/.sigstore` |
| A registry that stores OCI artifacts | The certificate-bearing signature is an artifact next to the image, not inside it | GHCR in CI; the in-cluster registry for the demo |
| A verifier that knows which identity to expect | A valid signature from the wrong workflow is still a valid signature | `policy/components/verify-keyless/verify-images.yaml` |

Nothing above is a secret. That is the point: there is no `COSIGN_PRIVATE_KEY`
in repository settings to leak.

## The signing flow, step by step

1. The runner exposes an OIDC token endpoint to the job (only because the job
   declares `id-token: write`).
2. `cosign sign --yes <image>@<digest>` requests a token scoped to the job.
3. cosign generates an ephemeral keypair, sends the public key plus the token to
   Fulcio, and receives an X.509 certificate. The certificate's SAN is the
   workload identity; its lifetime is minutes, not months.
4. cosign signs the image digest, uploads the signature and certificate to Rekor,
   and writes the signature to the registry as an artifact next to the digest.
5. The ephemeral private key is discarded.

The result is a signature that is only as trustworthy as the identity in the
certificate — which is why verification always takes **both** an issuer and an
identity.

## The identity string, and why you should print it rather than guess

For a workflow run directly from a branch, the certificate SAN looks like:

```
https://github.com/<owner>/<repo>/.github/workflows/<workflow-file>@refs/heads/<branch>
```

Note what is *not* in there: the commit SHA, the actor, the run ID. The identity is
the workflow file plus the ref. Two consequences:

- Moving the pin from `refs/heads/main` to `refs/heads/release/*` is a policy
  decision with real weight; wildcards here are how this control gets quietly
  weakened.
- If a job calls a **reusable workflow**, the identity is derived from the workflow
  reference claim in the token, which names the workflow that actually ran. A
  pipeline refactored into a shared reusable workflow changes its own identity,
  and the policy must be updated in the same change.

Rather than trusting this document, read the identity out of a real signature:

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/' \
  ghcr.io/<owner>/payments-api@sha256:<digest> \
  | jq -r '.[0].optional.Subject'
```

Then paste that exact string into `subject:` in the verification policy. A policy
whose subject was guessed is a policy that either rejects everything or accepts
too much, and you will not find out until the incident.

## Verifying outside the cluster

```bash
# Signature only
cosign verify \
  --certificate-identity "https://github.com/example/supply-chain-security-pipeline/.github/workflows/secure-supply-chain.yaml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/example/payments-api@sha256:<digest>

# SBOM attestation, with the predicate printed
cosign verify-attestation \
  --type spdxjson \
  --certificate-identity "https://github.com/example/supply-chain-security-pipeline/.github/workflows/secure-supply-chain.yaml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/example/payments-api@sha256:<digest> \
  | jq -r '.payload' | base64 -d | jq '.predicate.spdxVersion'
```

## Reproducing it end to end

1. Fork or copy this repository and enable Actions.
2. Confirm the workflow's `permissions:` block contains `id-token: write`. Without
   it, cosign fails with `getting signer: getting OIDC token: ...` rather than a
   permission error, which is a confusing way to learn this.
3. Push to `main` (or run `workflow_dispatch`). The job logs the digest and the
   signature steps.
4. Read the actual identity out of the signature with the `cosign verify` command
   above; it will contain *your* owner and repo.
5. Put that string in `policy/components/verify-keyless/verify-images.yaml`, and
   also update `imageReferences` to your GHCR path.
6. `kubectl apply -k policy/overlays/keyless`, then try to deploy:
   - the signed digest → admitted;
   - an unsigned image with a plausible tag → denied with
     `failed to verify image ... no signatures found`;
   - a correctly signed image from a *different* workflow → denied with a
     subject mismatch.

Steps 6's negative cases are the part people skip. A policy that only has a
positive test has never been shown to reject anything.

## What keyless does not give you, and where it breaks

- **It is not offline.** Signing needs Fulcio and Rekor; verification needs the
  TUF root (cached, but it must be fetched at least once and refreshed before
  root expiry). Air-gapped clusters need a private Sigstore deployment
  (Fulcio + Rekor + CT log + own TUF root) and a policy pinned to that root, or
  key-based verification.
- **It does not stop a compromised workflow.** If an attacker can merge to `main`,
  they inherit the identity. Keyless makes the *identity* trustworthy, not the
  *code path*.
- **The transparency log is append-only, not confidential.** Signature metadata
  and the identity are public. That is usually acceptable; it is worth stating
  before someone assumes otherwise.
- **Replays are not a concern, tag re-pointing still is.** The signature covers a
  digest. Nothing stops a registry from pointing `:latest` at an unsigned digest —
  which is exactly why `policy/base/20-disallow-latest.yaml` exists separately.
- **Fork PRs cannot sign.** Pull requests from forks get no OIDC token and no
  package write. The workflow therefore gates signing on
  `github.event_name != 'pull_request'`; fork PRs get build + scan + SBOM, but no
  signature, and cannot produce a deployable artifact.

## The local-key fallback used by the demo

`scripts/pipeline.sh` signs with `cosign sign --key keys/cosign.key` and
`--tlog-upload=false`, and `policy/overlays/local-key` verifies with that public
key (`ignoreTlog: true`). This exists because a laptop has no OIDC issuer, and
because the demo must run without network access to Sigstore.

What is lost, stated plainly:

| | Keyless (CI) | Local key (demo) |
|---|---|---|
| Trust anchor | Fulcio CA + OIDC issuer | One public key in a Secret |
| Identity | Workflow file + ref, verifiable by anyone | Whoever holds the private key |
| Transparency | Rekor entry required | Waived (`ignoreTlog: true`) |
| Rotation | Automatic (minutes-long certs) | Manual; a leaked key is trusted until removed from the policy |
| Repudiation | Signature proves the workflow ran | Key holder can sign anything, anywhere, forever |

The demo key is a throwaway generated on first run at `keys/cosign.key`, and it is
git-ignored. It is not a template for production use; the keyless overlay is.

## A note on the cosign version

This repo pins **cosign v2.6.5**. cosign v3 moved signing toward OCI 1.1 bundle
artifacts by default, and Kyverno's `verifyImages` historically reads the legacy
`.sig` / `.att` tag layout that v2 writes. The pin is deliberate: it keeps the
pipeline and the admission policy reading the same storage format. If you upgrade
cosign, verify against a real cluster that your Kyverno version still finds the
signature before rolling it out — this is the kind of change that fails open into
"no signatures found" on every deploy.
