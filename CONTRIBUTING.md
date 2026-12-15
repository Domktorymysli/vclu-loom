# Contributing

Read [AGENTS.md](AGENTS.md) and [docs/architecture.md](docs/architecture.md) first.

- `make check` runs what CI runs (format, generated code up to date, build, race tests, cross-build); `make lint`, `make vulncheck`, `make fuzz` and `make contract` (needs python3) run the other CI jobs.
- Generated code in `clusters/` is changed through `cmd/loomgen`, then `make gen`. `make gen` downloads the connectedhomeip data model XML at a pinned commit into `out/` and verifies its sha256 list; it needs network access the first time. Do not commit the XML: its CSA notice does not allow redistribution.
- One change per pull request, with the spec section it implements.
- Do not paste text from the Matter specification; cite the section number and describe the rule in your own words.

## CI on pull requests

Pull requests from forks run on GitHub-hosted runners with a read-only token and no secrets. A maintainer approves the first run for new contributors. Pushes to `main`, tags and nightly jobs run on the project's self-hosted runner, which never runs code from forks.

Contributions are licensed under the Apache License 2.0, like the project.
