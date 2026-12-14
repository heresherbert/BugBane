# Changelog

## 0.83 (2026-12-14)

### Changed

- pymobiledevice3 11.57.0 → 11.71.0, with two new packages it needs (apple-symbols, symbolicator-server); pyasn1
  and pyopenssl are no longer included.
- MVT 2026.11.2 → 2026.11.30.
- av 19.0.2 (locked for non-macOS platforms; replaces the withdrawn 18.1.0).
- Development tools: uv 0.13.13, pypi-attestations 0.0.32, sigstore 4.6.0, fontTools 4.69.1.

## 0.82 (2026-11-24)

### Fixed

- The system log search no longer reports "No attack-kit messages found" when the iPhone's log couldn't be read.
  It now says that the log couldn't be read, and the result counts as partly checked. Matches found before a
  search failed or timed out are kept.
- The backup check by MVT is no longer reported as clean when MVT stopped with an error or read no records.

## 0.81 (2026-11-24)

### Changed

- pymobiledevice3 11.57.0 (from 11.50.2) with ansilogs 1.2.0. Development tool updated: uv 0.13.8.

## 0.80 (2026-11-15)

### Changed

- pymobiledevice3 11.50.2 (from 11.49.1) with sslpsk-pmd3 1.2.2. Development tools updated: pytest 9.2.0,
  uv 0.13.7, pypi-attestations 0.0.31 and fonttools 4.68.0.

### Fixed

- The running-programs check no longer reports iOS's own software-update helper (UpdateBrain) as running from an
  unusual place while an update is being prepared. Only that one Apple folder is accepted.

## 0.79 (2026-11-10)

### Changed

- pymobiledevice3 11.49.1 (from 11.19.4) and MVT 2026.11.2 (from 2026.9.28), verified with full checks on a
  real iPhone (iOS 27.0.1). The device tools now need 12 fewer third-party packages.

### Fixed

- If switching the temporary backup encryption back off ends with an error even though the setting changed,
  the check now asks the iPhone and completes the cleanup instead of leaving a reminder behind.

## 0.78 (2026-11-09)

### Security

- Pillow 13.0.0 (from 12.3.0) and certifi 2026.10.23 (from 2026.7.22) in the app, fixing published
  vulnerabilities in the locked versions. Development tools updated for the same reason: pyasn1 0.6.5,
  dnspython 2.9.1, brotli 1.2.1, brotlicffi 1.2.1.0 and uv 0.13.6.
- The list of reviewed package versions is now `requirements/reviewed.list`, so GitHub no longer reads it as a
  requirements file and raises alerts for versions that aren't installed.

## 0.77 (2026-10-14)

### Changed

- A website of a monitoring-app maker seen in a browser (for example a Wondershare page, from the maker of
  FamiSafe) now says which browser and what kind of record it was found in (saved history or stored website
  data), on which date, that closing tabs doesn't remove it, and how to clear it in Firefox, Safari or Chrome.
  Results saved by earlier versions keep their original wording.

## 0.76 (2026-10-06)

### Changed

- Development tooling: uv updated to 0.12.20.

## 0.75 (2026-10-03)

### Security

- **Verified threat-list downloads.** BugBane downloads the public indicator lists itself instead of through
  `mvt download-iocs`, and only replaces a list that comes from an allowed source, is a valid STIX2 bundle within
  its size limit, and hasn't suddenly lost more than half of its indicators; otherwise the current copy is kept.
  A manifest records each list's SHA-256, indicator count and download time.
- **Reproducible build.** Two builds of the same commit produce byte-identical apps. Each release carries a
  CycloneDX SBOM and the SHA-256 of every file in the app.
- **Cryptographically verified provenance.** The dependency gate verifies PyPI attestations with Sigstore (the
  signature, the transparency log, the exact file and the publisher's identity) for every locked package that
  has them, instead of trusting PyPI's summary.

See [docs/SUPPLY-CHAIN.md](docs/SUPPLY-CHAIN.md).

## 0.74 (2026-10-03)

### Security

- CI submits the exact locked dependencies (every package and version, transitive ones included) to GitHub's
  dependency graph on every push, so GitHub's security alerts for this repository track what the app actually
  installs.

## 0.73 (2026-10-02)

### Fixed

- The support log shows the installed MVT version again instead of "?" (both tool versions are now read from
  the installed packages).
- The server log no longer fills with `BrokenPipeError` tracebacks when a browser tab closes or reloads while
  the page is polling for progress.

## 0.72 (2026-10-02)

### Security

- **Locked dependencies.** Every package in the app (pymobiledevice3, MVT and everything they pull in) is
  pinned to an exact version and the SHA-256 of each file, for all platforms, and installed from wheels only:
  no package code runs during installation. Before, only the two top-level packages were pinned.
- **Vetting gate for updates** (`scripts/deps.py vet`): a 7-day cooldown on new releases, known-vulnerability
  checks (OSV), publisher provenance, wheel integrity and a code diff against the previous version. CI runs it
  on every change and audits every locked package daily. See [docs/SUPPLY-CHAIN.md](docs/SUPPLY-CHAIN.md).
- The embedded Python's GitHub attestation is verified at build time, in addition to its pinned checksum.
- CI actions are pinned to commit SHAs and check out without credentials.
- The app bundle carries no `.pth` start-up hooks.

### Changed

- With the cooldown, a few dependencies sit one release back from the newest (for example cryptography
  50.0.1, fastapi 0.141.1, uvicorn 0.53.0) until their latest releases have been public for a week.

## 0.71 (2026-10-02)

### Fixed

- If switching backup encryption back off doesn't go through at the start of the analysis, BugBane tries
  again when the check ends (before, it waited for the next connection to offer the restore).
- Firefox history dates are read correctly whether stored in milliseconds or microseconds; an unreadable date
  or backup manifest no longer stops the browser check.
- A tool that doesn't stop when asked is now forced to quit instead of interrupting the check.
- The support log shows the bundled pymobiledevice3 version again instead of "?".
- Pressing Ctrl+C on `app/server.py` cleans up like quitting the app (restores the phone's settings, erases
  temporary data).
- Reloading the page while viewing a History entry with `--demo` stays on that entry.

## 0.70 (2026-10-02)

### Changed

- pymobiledevice3 11.19.4 (from 11.17.0), verified with a full check on a real iPhone (iOS 27, encrypted
  backups): pairing, diagnostic snapshot, backup password, passcode prompt, backup and analysis.

## 0.69 (2026-10-02)

### Added

- **Update check.** Each time BugBane opens it asks GitHub whether a newer release exists and, if so, shows
  "Update available" in the toolbar with a link to the release. Nothing about the person, the Mac or the phone
  is sent.
- **Fresh threat lists on every launch.** Indicator lists older than a day are downloaded when the app opens
  (and still before each check), so new spyware and stalkerware fingerprints arrive without an app update.
- **Daily dependency updates.** Dependabot proposes new MVT and pymobiledevice3 releases the day they appear;
  CI tests each one, including a replay of every public indicator.

### Changed

- The privacy screen and README list the GitHub release check among the app's network calls.
- The embedded-Python pin moved to `requirements/runtime.conf`.
- MVT 2026.9.28 (from 2026.9.21); test and build tools and CI actions updated.

## 0.68 (2026-10-02)

First public release.

### Added

- **Self-contained app.** `BugBane.app` carries its own Python 3.12 (python-build-standalone, SHA-256 pinned in
  `requirements/runtime.conf`) with pymobiledevice3 and MVT, so running it needs no Homebrew, setup or Terminal.
  The bundle is never written to; data lives in `~/Library/Application Support/Bugbane`. Apple silicon for now.
- **Clean installs.** `install.sh` builds in a temporary folder, finds every other copy of the app by bundle ID
  and name, moves strays to the Trash and leaves exactly one in `~/Applications`. History is kept.
- **Crash-safe backup encryption.** The temporary backup password is saved in the macOS Keychain before the
  phone is changed. After an interrupted check, a card offers to switch encryption back off, including before
  the consent step (the phone is matched by its USB identifier; nothing is read from it). A timeout is reported
  separately from other failures, with retry guidance.
- **Known-answer detection tests.** Every public indicator is planted in hand-made artifacts and replayed
  through the checks (`tests/replay.py`, `scripts/detection_report.py`, [docs/VALIDATION.md](docs/VALIDATION.md)):
  7,362 of 7,362 caught, with negative controls for everyday software and look-alike domains. CI replays the
  live indicator lists on every push and daily.
- **Per-iOS-release fixtures** pin the forensic-artifact layout per iOS line (restart-diary name and behaviour,
  pathless-daemon resolution), so an iOS format change breaks a test before it can produce an empty result.
- **Support log**, shown in plain text before it is saved, with names, identifiers, paths, email addresses and
  the launch token removed.
- Time estimate for the full check based on the phone's used storage, and a "before you start" checklist.
- The Mac stays awake during a check; an unplugged iPhone ends the backup with a clear message.

### Changed

- **New interface.** A calm, dark examination record: a step rail and a fixed action bar; results read as one
  record (verdict, the findings behind it, a summary label, next steps, every check). Each finding level has one
  name, colour and shape everywhere (Needs an expert, Worth a look, Good to know, No matches, Not checked), and
  a clean result is never shown in green. English and Hungarian copy rewritten to be plain and conclusion-first.
- **Safer advice.** Monitoring-app findings no longer suggest removing the app without warning that removal can
  alert whoever installed it. The consent screen now discloses the temporary backup encryption.
- **Name and identity.** The app is spelled **BugBane**, with a new logo (a fine-tooth comb) and app icon.
  Colours, spacing and radii come from `app/ui/tokens.css`.
- **Printable report** matches the results screen: dark on screen, ink on white when printed, level shapes,
  model name and method. It embeds Latin and Hungarian subsets of Newsreader and IBM Plex (the Plex subsets
  renamed as their licence requires), so a saved report loads nothing from the network.
- Directory indicators match files inside the folder on a path-component boundary.
- Monitoring-app makers with everyday products are named in browsing-hit explanations, and the same maker is
  reported once across checks.
- Before consent, the app no longer opens a session with a connected iPhone.

### Fixed

- A prompt can no longer be hidden by opening How it works or History.
- Stop, Erase and Delete confirm in the page instead of `window.confirm()`, which returns false in a WKWebView.
- Screen readers get a status region and an alert region instead of hearing the whole screen every second;
  focus moves to each new screen's heading; contrast of buttons and labels.
- The iOS-update check works in the bundled app: Apple's catalogue chains to Apple Root CA, now shipped in
  `app/scan/apple_roots.pem`.
- A check with nothing to examine (for example no Firefox or Chrome history) no longer makes a result
  "partial", and partial results explain the actual reason.
- A phone with only Apple's apps says so instead of "0 apps checked".

## 0.2.0 (pre-release, not published)

The first internal pre-release.

- Local web UI (HU/EN) with language picker, plain-language walkthrough, privacy screen with explicit
  consent, guided connect / Trust / passcode steps, live progress, results, and History
- Checks: apps (sideloaded, TestFlight, Screen Time, remote-access, known stalkerware), profiles and MDM,
  VPN/DNS/filters, running processes, Jetsam snapshots, shutdown.log, crash patterns, unified-log
  markers (DarkSword/Coruna), MVT backup analysis, Firefox history, iOS version
- Exact-match indicator engine over MVT's STIX2 feeds; explains shared-analytics-domain false positives
  instead of alarming
- Database-only encrypted backup that works when the Mac has far less free space than iOS asks for;
  passcode-prompt handling with automatic retries
- Privacy: local-only server with token and CSP, raw data erased after analysis, on stop and on quit
  (plus a sweep at the next start), results-only History, anonymous consent log, "forget this iPhone"
  on finish, temporary backup encryption switched back off
- Installer: runtime in `~/Library/Application Support/Bugbane`, app in `~/Applications`
