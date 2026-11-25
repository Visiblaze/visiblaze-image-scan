# Security

This action runs on your own runner, next to the image your job just built and whatever
credentials that job holds. It downloads three binaries and executes them, and it sends a scan of
your image to Visiblaze with your job's identity token.

## What protects you

- **Nothing it runs floats.** The scanner, syft and cosign are pinned in `pins.env` by version and
  SHA-256, and the action refuses to run anything whose digest differs. Our own scanner must also
  carry a signature from the Visiblaze release workflow, which cosign checks before it runs.
- **The token only goes to Visiblaze.** The job's OIDC token, minted for the audience
  `visiblaze-image-scan`, is sent only to an origin listed in `pins.env`. Any other `api-url` is
  refused.
- **Your image never leaves the runner.** What is sent is the scan: package names, versions and
  licences, secret findings as a pattern id and a location (never the value), configuration
  findings, the image's digests, and the CycloneDX SBOM. Not the image, its layers or file contents.
- **Integrity failures always fail the job,** whatever `fail-on-error` says. Only availability
  (no verdict in time, a refused submission, a download that did not happen) follows
  `fail-on-error`.

## Reporting a vulnerability

Please report privately, not in a public issue.

Use **[GitHub private vulnerability reporting](https://github.com/Visiblaze/visiblaze-image-scan/security/advisories/new)**
on this repository. If that is unavailable to you, email **security@visiblaze.com**.

Please include the action SHA you pinned and the scanner version from the job log.

## What is in scope

- Anything that causes image contents, a secret's value, or source text to be transmitted.
- Anything that causes an unverified or unpinned binary to execute.
- Anything that lets the scan or the job's token be sent to an origin not listed in `pins.env`.
- Anything that lets a blocked image pass, or an image that was never scanned be reported as judged.

## What is not

- A verdict you disagree with. CVE data and your repository's policy decide it; open a normal issue
  or change the policy.
