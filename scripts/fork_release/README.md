# Fork preview distribution

This is the GitHub Releases lane for `GoatEXE/hermes-agent`, not the upstream
stable/R2 or Microsoft Store pipeline. Its repository and feature-branch guards
must remain in place. The source version stays `0.0.0`; the workflow derives a
unique `v0.0.0-nightly.N` tag from its run number.

## Download contract

- Windows x64: full-payload NSIS EXE and portable ZIP.
- macOS Apple Silicon: full-payload DMG and ZIP.
- Three companion blockmaps, `nightly.yml`, `nightly-mac.yml`, final-byte
  `SHA256SUMS`, and `BUILD-MANIFEST.json`.
- Linux publication is pending native install/launch acceptance. The available
  AppImage build path is not evidence of Linux feature support.

The checked-in policy explicitly sets `requireSignatures: false`. These remain
**manual previews without publisher signing or notarization**, not trusted
production releases. macOS bundles receive a free ad-hoc signature
(`identity: '-'`), including nested code and a final outer resource seal; no Apple developer
account, certificate, keychain discovery, or notary credentials are used. The
fork's post-pack adapter binds only the current packager instance and signs at
builder's post-fuses signing phase, reusing the official entitlement/ignore
policy. Tool hashes are refreshed after child signatures and before the outer
seal. This adapter deliberately bypasses the pinned builder's certificate
selection: its `'-'` qualifier can otherwise match a certificate name containing
a hyphen. Signature caching and notarization-only wheel/Chromium signing are
disabled in this lane.

Automatic updates remain disabled, including on macOS. Ad-hoc signature validity
does **not** establish Gatekeeper acceptance or notarization. Feeds and blockmaps
do not establish signing or update readiness. Preserve quarantine and do not
disable operating-system protections globally. Windows previews remain unsigned.

The diagnostic artifact-reuse workflow can select any one of these four formats
with `package_target`, or all four with the default `all`. It never publishes;
its old-package receipts cannot replace current-source release acceptance.
Its `macos_runner` input permits the standard `xcode-27` Apple Silicon image
as a bounded diagnostic alternative to `macos-15`; availability is not assumed.
Both choices retain the ARM64 check and fresh hosted-VM requirements.
Source admission uses the job's read-only Actions token for GitHub metadata,
refuses redirects, and never emits the token; public shared-IP rate limits are
not a reason to relax source-custody validation.

The preview has a persistent fork-specific app identity and separate Hermes,
Electron and shared-auth paths. It does not migrate the ordinary installation's
credentials or configuration. The secure-command plugin is a separate optional
consumer, not automatically installed or enabled by downloading the app. Host
execution still requires its own explicit opt-in, local authority and project
grants; output filtering is not a sandbox or an exfiltration guarantee.

## Admission and custody

`.github/workflows/fork-nightly.yml` prepares the exact committed source through
`scripts/bundles/desktop.py --distribution-config`, then packages only the
admitted prepared request. Native build jobs have read-only repository
permissions and receive no signing or publishing credentials.

Two builds feed four **separate fresh hosted VMs**: Windows EXE, Windows ZIP,
Mac DMG, and Mac ZIP. The smoke adapter refuses developer-machine installation.
The macOS lanes use the explicit `macos-15` Apple Silicon runner rather than
the moving `macos-latest` pool, and refuse a runner that does not report ARM64.
It requires fresh fork profile paths, validates installed stamps and bundled
runtime provenance, launches the real installed Electron application, checks
local backend ownership, and calls the Bitwarden metadata RPC without vault
credentials. The installed `vault.sources` response must also report Bitwarden
available without a manually configured binary path or a system `bw` install;
an empty cached item list alone does not prove dependency readiness. The pinned
Password Manager CLI is supplied by PM in the bundled payload, distinct from the
optional `bws` Secrets Manager integration. Its installed pin and `--version` are
checked after packaging using a private CLI appdata directory, never a real account.
Only successful live checks produce
a hash-bound receipt. Windows
uses real known-folder paths; environment overrides are not treated as proof
that its native OS home moved.

The publisher accepts only same-run assets and all four matching native
receipts. `assembly.py` checks source/config hashes, final package bytes,
platform-specific feeds, required blockmaps and explicit asset selection before
writing the manifest and checksums. Receipt hashes do not authenticate
third-party receipts; same-run workflow custody is part of the trust boundary.

Only the publisher receives `contents: write`. It creates a prerelease on this
fork, refuses release clobbering, verifies tag/source identity, then downloads
all published bytes and compares them with the admitted checksums. Existing
release assets must not be silently replaced.

## Local source checks

Use the project's prepared test interpreter and canonical runner:

```sh
HERMES_PYTHON="$PWD/.venv/bin/python" scripts/run_tests.sh \
  tests/scripts/fork_release tests/scripts/test_distribution_build.py \
  tests/agent/test_project_command_execution.py \
  tests/agent/test_project_secret_commands.py tests/agent/project_commands \
  tests/hermes_cli/test_local_runtime_processes.py \
  tests/hermes_cli/test_plugin_project_commands.py \
  --file-retries 0 -- -m 'not live' -q
```

Run Windows-marked tests on native Windows with the PM-provisioned Python/Git
Bash toolchain. macOS passes with Windows skips are only macOS regression
proof. Unit tests, packaging preflight, and workflow lint do **not** establish a
successful native build, installed-app acceptance, or a published release.

Signing/notarization provisioning, signed update acceptance, Linux installation
acceptance, and optional plugin distribution each require their own verified
work; this preview must not claim them by inference.
