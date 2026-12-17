# Visiblaze image scan

Scan a container image your workflow just built, and gate on Visiblaze's verdict **before you push
it**.

The scan runs on your runner. The platform matches CVEs against Visiblaze's feeds, judges them with
your repository's policy, and signs the verdict. The action exits 2 when the verdict blocks the
image, so a push placed after it never runs for a blocked image.

## Usage

```yaml
permissions:
  contents: read
  id-token: write          # the job's OIDC token is how Visiblaze knows which repository this is

steps:
  - uses: actions/checkout@<commit-sha>
  - run: |
      docker build -t app:ci .
      docker save app:ci -o "$RUNNER_TEMP/app.tar"
  - uses: Visiblaze/visiblaze-image-scan@<commit-sha> # vX.Y.Z
    with:
      image: docker-archive:${{ runner.temp }}/app.tar
      tenant: <your-tenant-id>
      api-url: https://<your-visiblaze-endpoint>
  - run: docker push <registry>/app:${{ github.sha }}   # runs only if the image was not blocked
```

Pin the action by commit SHA, never by tag: the SHA you pin decides which scanner, syft and cosign
run. See [examples/visiblaze-image.yml](examples/visiblaze-image.yml).

## Before the first run

- **Allow image scans for the repository** in Visiblaze (Pipeline access). Without it, Visiblaze
  refuses this job's token.
- **Choose what blocks.** In your repository's pull request policy, turn on the image analyses
  (vulnerabilities, secrets, configuration) and set their thresholds. Without a blocking policy,
  verdicts are reported and never block.

## Inputs

| Input | Default | |
|---|---|---|
| `image` | required | `docker-archive:PATH` (the output of `docker save`), `oci-dir:PATH`, or a registry reference |
| `tenant` | required | Your Visiblaze tenant id |
| `api-url` | required | Your Visiblaze endpoint; must be an origin listed in `pins.env` |
| `repo-key` | this repository | `"<provider>#<external_id>"` |
| `platform` | every platform | Scan only this platform of a multi-platform image |
| `name` | the tag | A display name |
| `verdict-timeout` | `120s` | How long to wait for the verdict |
| `fail-on-error` | `false` | Fail the job when no verdict arrives or the submission is refused. A blocked image fails it either way |
| `dry-run` | `false` | Scan only and send nothing |
| `sarif-output` | | Also write secret findings as SARIF here |

## Outputs

`status` is `pass`, `warn`, `withheld` (a fail your policy does not let block), `blocked`,
`no-verdict`, `error` or `dry-run`. Also: `decision`, `blocks`, `scan-id`, `config-digest`,
`index-digest`, `critical`, `high`, `verdict-file`, `sbom-file`, `sarif-file` and `scanner-version`.

## Multi-platform images

An image built for several platforms (`docker buildx build --platform linux/amd64,linux/arm64
--output type=oci,...`, passed as `oci-dir:`, or a multi-arch registry reference) is scanned once per
platform. Each platform is judged on its own, by its own config digest, and the verdict blocks the
image when **any** platform is blocked. `config-digest` lists every platform's, `index-digest` is the
image index's, and `verdict-file` holds the most severe platform's verdict with each platform's
beside it. Push the scanned layout with its digests preserved (for example `skopeo copy --all
--preserve-digests oci:DIR docker://REF`) so the index your cluster pulls is the one that was judged.

## Exit codes

| Exit | When |
|---|---|
| 0 | Pass, warn or withheld; or, with `fail-on-error: false`, no verdict or a refused submission (a warning says which) |
| 2 | The verdict blocks the image |
| 1 | An integrity or configuration failure (a digest or signature that does not match, an origin not allowed, an archive outside the checkout and `RUNNER_TEMP`, a `sarif-output` outside the checkout or through a symlink, a `verdict-timeout` that is not a duration), an image that does not exist, or a failure with `fail-on-error: true` |

A `docker-archive:` or `oci-dir:` path must be inside the checkout or the job's `RUNNER_TEMP`, and
not a symlink: anywhere else on a self-hosted runner is another job's files.

A pull request from a **fork** gets no OIDC token from GitHub, so the image is scanned but cannot be
judged: the action warns and reports `status: no-verdict`, which `fail-on-error` treats like any
other image that was not judged (exit 0 by default, exit 1 with `fail-on-error: true`).

Linux runners only, amd64 and arm64. See [SECURITY.md](SECURITY.md) for what leaves your runner.
