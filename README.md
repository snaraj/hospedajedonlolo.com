# hospedajedonlolo.com

Hospedaje Don Lolo is a family farm-stay. Browse the rooms, photos and
film on one page.
The page uses the first Spanish or English preference in your browser and
defaults to English if neither is listed. Use the language switch to change it.
Select **Show the map** or a nearby place to load Google Maps.

To ask about a stay, enter your dates, guest count and room type. Choose
WhatsApp or email, review the message and send it from the selected app.
The booking form sends nothing to this server. The property confirms
availability and rates separately.

## How it works

A Go server built with the standard library embeds the HTML, stylesheet,
script and six fonts from `site/` byte for byte. A read-only volume holds
fourteen photographs, fifteen smaller copies and the film. The server
serves them at `/assets/<name>` and marks a content-addressed response
immutable only when `<name>.<sha256>.<ext>` matches the file's digest.

`site/site_test.go` pins the embedded files by SHA-256. The server checks
the volume against `site/media.go` before starting and serves the verified
bytes from memory, with Range support for the film. There is no frontend
build, Node or npm.

## Run it locally

Requires Go 1.26 or newer. Make the smaller copies from the photographs
(`docs/media-derivatives.md`), stage all thirty files into the volume layout
the server reads (`immutable/<sha256>/<name>`), then start it:

```bash
scripts/stage-media.sh <directory-with-the-30-media-files> /tmp/donlolo-media
MEDIA_ROOT=/tmp/donlolo-media MEDIA_MAX_CONCURRENT=8 go run ./cmd/server
```

The page is then at <http://localhost:8080/>. `scripts/stage-media.sh` makes a
real copy of each pinned file and verifies its size and digest before and
after copying; it refuses anything that does not match `site/media.go`, and
running it again changes nothing. `PORT`, `LOG_FORMAT` (`json` or `text`) and
`LOG_LEVEL` are optional; `/livez` and `/readyz` are the health endpoints.

## Repository layout

- `site/` — the published content and its pins.
- `cmd/server`, `internal/server` — the origin: routing, security headers and
  Content-Security-Policy, the verified media store, request logging.
- `chart/` — the Helm chart: two replicas, the media claim mounted read-only,
  ingress from one named tunnel connector only, no egress.
- `compliance.json` — what the site records, stores and hands to third
  parties, kept honest against the source and the live site by
  `scripts/ci/compliance_manifest.py`.
- `scripts/ci/` — the contract suites and pins the PR gate runs.

`AGENTS.md` is the contract for anyone changing this repository, including
the exact local gate under "Quality gates".

## Releases

Every merge that changes the shipped artifact advances exactly one patch and
is released by CI alone, after the protected-main gate run and the
exact-SHA successful CodeQL run for the same commit are both verified. The
publisher builds both architectures, scans source dependencies
with `--include-dev-deps` and the final image with a checksum-pinned Trivy
binary at HIGH/CRITICAL, signs the image and the chart without a stored key,
and validates each platform's provenance and SBOM against a
strict raw SBOM schema. After the pre-manifest alias and SBOM proof re-binds
both public aliases to the produced digests, it publishes one immutable
GitHub Release carrying one canonical JSON evidence manifest. A weekly read-only audit
re-checks the latest Release. `docs/release-governance.md` is the runbook.

## Licence

The code is MIT-licensed (`LICENSE`). The fonts are SIL Open Font License 1.1
(`ATTRIBUTION.md`, `LICENSES/OFL-1.1.txt`). The page's text, the photographs
and the film belong to Hospedaje Don Lolo and are not covered by the MIT
licence.
