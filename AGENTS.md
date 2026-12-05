# AGENTS.md

`isp-flow-test.py` is a single-file Python tool that diagnoses a per-flow broadband fault (some
connections fast, others slow, each staying that way) and packs the evidence into a zip for an
ISP support ticket. Users download the one script and run it with `uv run`.

## Layout

| Path | What |
| --- | --- |
| `isp-flow-test.py` | The whole tool. PEP 723 inline metadata declares Python and its optional packages |
| `docs/DEVELOPMENT.md` | Architecture, code map, data formats, tests, CI and releasing: read it before changing code |
| `tests/test_parsers.py` | Pure unit tests (parsers, statistics, budget); need nothing |
| `tests/test_live.py` | Real sockets against a local HTTP server, synthetic captures, the report pipeline; no internet |
| `tests/test_lab.py`, `tests/lab/` | End to end in a network-namespace ECMP lab (Linux, root, `ISP_FLOW_LAB=1`) |
| `tests/fixtures/` | Saved scamper output |
| `pyproject.toml` | Tool configuration only (pytest, ruff); there is no package to build |
| `.github/workflows/ci.yml`, `release.yml` | CI (lint, tests, lab) and the tag-driven release |

## Build, test, lint

There is no build step. The commands CI runs:

```sh
uvx ruff check .                 # lint (config in pyproject.toml, line length 130, target py39)
bash -n tests/lab/ecmp-lab.sh    # shell syntax of the lab script

# unit and local tests (everything except the lab)
uv run --no-project --with pytest --with hypothesis --with scapy --with rich --with certifi \
    python -m pytest -m "not lab" -p no:cacheprovider

# the ECMP lab: Linux, root, plus iproute2, traceroute, tcpdump, scamper and tshark
sudo ISP_FLOW_LAB=1 python -m pytest -m lab
```

CI runs the non-lab tests on Ubuntu and macOS with Python 3.9 and 3.13 (Ubuntu also installs
tshark; tests that need it skip without it). The lab needs network namespaces and `tc` as root,
so it runs only on GitHub-hosted Ubuntu.

Don't run the tool itself against the real internet to test a change: a default run can download
over 100 GB. Use the tests, or `--report-only DIR` against a saved results folder.

## Conventions

- **One file, no package.** Keep runtime dependencies optional: a missing Rich, scapy or
  truststore/certifi degrades the run and never stops it.
- **Python 3.9 compatible:** no `match`, no runtime `X | Y` unions, no 3.12 f-string grammar
  (no backslashes or reused quotes inside `{…}`). The 3.9 CI job catches these.
- **The output folder is the interface:** every measurement goes to disk as it's taken, and the
  report is a pure function of the folder (`--report-only`).
- **Unprivileged by default:** only `tcpdump`, the scapy probe child and `scamper` run through
  `sudo -n`.
- Changing the results format or analysis: see `docs/DEVELOPMENT.md` ("Results folder format",
  "Extending") and keep saved runs readable.
- British English in docs and output text.
- Commit messages: short imperative sentences (`Remove dead CURL_FMT constant…`), releases as
  `vX.Y.Z: summary`; Dependabot uses `build(deps): …`.

## Releasing

Bump `VERSION` in `isp-flow-test.py`, merge, then push a matching tag (`vX.Y.Z`).
`release.yml` reruns CI, checks the tag matches `VERSION` and publishes a GitHub release with the
script and its `.sha256`. Only the owner tags releases.

## Working rules

- Change things on a branch and open a pull request; don't push to `main`.
- Never commit secrets, tokens, `.env` files or private keys (for example a `PEERINGDB_API_KEY`),
  or results folders (`flow-report-*`), which hold a user's IP addresses and traceroutes.
- All GitHub Actions are pinned to full commit SHAs with the version in a comment; keep them so.
- In Claude Code cloud sessions use `gh api` (REST) rather than `gh pr` / `gh issue`: the GitHub
  proxy blocks GraphQL.

## Environment

**Cloud-ready** for editing, linting and the non-lab tests: they need only Python, uv and
packages from PyPI, and the live tests use a local server. In Claude Code cloud sessions,
`.claude/hooks/cloud-setup.sh` (a SessionStart hook) installs uv from astral.sh when it's missing;
the environment's network access must allow `astral.sh` and GitHub release downloads (Limited
mode may block them). The ECMP lab needs root with network-namespace and `tc` privileges, which a
cloud session may not grant; leave it to CI. Running the real tool needs macOS and a broadband
line, so that's local only.
