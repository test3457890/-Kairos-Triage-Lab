# Portfolio update standard v1.0

Project: `test3457890/-Kairos-Triage-Lab`. Canonical maintenance source: [update-program](https://github.com/test3457890/update-program). This is a vendored, independently runnable maintenance tool, not a background agent; no runtime dependency on that repository. Python 3.10+ is required only for the helper. Git is required for source discovery; OpenSSL for detached-signature verification.

## Project-specific boundary

Air-gapped lab: online discovery is disabled in the shared tool. Verify a package and detached manifest in a trusted offline environment with independently provisioned public key; do not download or execute samples.

## Check explicitly

Network discovery commands are refused for this air-gapped project.

Public release discovery is disabled for this project; use an authorized checkout or offline package instead.

## Verify a signed offline package

The release operator must create and sign the exact JSON manifest with a controlled offline signing key, and give the trusted public PEM key and its SHA-256 fingerprint through an independently authenticated path. No production key is included or provisioned. Example fields:
```json
{"schema":1,"project":"test3457890/-Kairos-Triage-Lab","channel":"stable","tag":"v1.0.0","platform":"windows","architecture":"x64","name":"package.zip","size":1234,"sha256":"<64 lowercase hex digits>"}
```
Run `python tools/portfolio-update/portfolio_update.py verify --package package.zip --manifest manifest.json --signature manifest.sig --key trusted-public.pem --trusted-key-sha256 <trusted fingerprint> --channel stable --tag v1.0.0 --platform windows --architecture x64`. Supply the actual expected version/platform/architecture and independently trusted fingerprint. Verification checks the signature, identity, length and SHA-256; it does not extract or launch anything. Production key enrollment, signing, key rotation and package publication are separate release work.

## Installation and recovery

Never install a development revision into a production app automatically. Show changes before confirmation, stop the active app, back up data separately, use the project's existing installer and test its recovery. Do not silently downgrade, overwrite local work, reset branches, run a background updater or send telemetry. Private credentials must stay in the user's existing Git credential mechanism.

## Tests

`python -m unittest discover -s tools/portfolio-update -p 'test_*.py' -v`. Tests generate disposable keys and packages and mock network paths. They never call GitHub or install an app. Run platform and application tests before merging. No production releases or keys are created by this draft.
