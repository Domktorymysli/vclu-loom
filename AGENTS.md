# vclu-loom: notes for agents

Pure Go Matter stack. Read `docs/architecture.md` before changing anything.

Rules:
- Dependencies: Go stdlib and `golang.org/x/*` only. Anything else needs a note in `docs/decisions/`.
- The Matter specification is the source of truth; matter.js is the reference for structure. When porting from matter.js, keep the NOTICE and say in the commit which matter.js file you followed.
- Every parser of network input gets a fuzz test.
- Time, randomness and network are injected; tests never sleep.
- Generated code (`clusters/`, `model/`) is not edited by hand; change the generator in `cmd/loomgen`.
- Comments short, one or two lines; reasons go in the commit message.

Checks: `make check contract` before every commit (`contract` needs python3); `make lint vulncheck fuzz` for the other CI jobs; `make contract-cert-selftest` (Docker) when touching `contract/cert`. CI runs on the self-hosted runner (`[self-hosted, loom]`), except pull requests from forks, which run on `ubuntu-latest` with a read-only token (`.github/workflows/ci.yml`); never use `pull_request_target`. `make gen` downloads the data model XML (`make data-model`); never commit the XML (see `docs/public-release.md`).
