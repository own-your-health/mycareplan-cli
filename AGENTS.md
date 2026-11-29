# AGENTS.md — mycareplan-cli

`mycareplan` reads a patient's own records from Qure4u's MyCarePlan app (which
practices brand as their own CarePlan app), for medrec (`medrec import --from
mycareplan`). Rust, on cli-common (`pk-cli-*`) and medical-common (`pk-med-*`),
pinned to tags.

## Layout

| File | What it owns |
|---|---|
| `src/cli.rs` | The command tree |
| `src/app.rs` | Dispatch; `profiles`, `orgs`, `config`, `info` |
| `src/orgs.rs` | Practices: the API root and its checks |
| `src/api.rs` | The API client: the OAuth client from the web app's script, the password and refresh grants, bearer reads held to the API's root |
| `src/auth.rs` | `auth *`, and `Reader`: reads that renew the token by themselves |
| `src/session.rs` | The vault entries (the one seam that knows where secrets live) |
| `src/records.rs` | The account, the lists, the signed documents' files, the patient id, and the FHIR records stream |
| `src/mapping.rs` | Past appointments as Encounters, vitals as Observations, the message threads as a transcript |
| `src/read.rs` | `patients list`, `records export`, `documents list\|download` |
| `docs/api.md` | Every request, how it was learned, and the traps |

## Medical data rules

- Real records never reach tracked files, commits, pull requests or issues.
  Tests and fixtures are synthetic: invented values, invented scenarios.
- Field names, paths and codes the API answers with are its contract and may
  appear in fixtures; which items, how many, dates, names and amounts never
  come from a real answer.
- No credential in argv or a log. The password reaches `mycareplan` by stdin,
  an environment variable, `op`, or a prompt. The web app's OAuth client is
  read at sign-in and never committed.

## Profiles and practices

Every command that uses a sign-in needs `--profile` (`MYCAREPLAN_PROFILE`) and
`--org` (`MYCAREPLAN_ORG`). There is no default and a lone one is never picked:
a missing one is exit 2 naming the configured ones. The vault entry is
`<profile>/<org>`.

## The API

Read `docs/api.md` before changing a request. A refused password counts
toward the account's lock: never retry a refused sign-in, and renew at most
once per command (`Reader`).

## Tests are offline, always

`cargo test` and `make verify` reach no server and no keychain:
`MYCAREPLAN_KEYCHAIN_SERVICE` makes the vault a test one with its key in a
file, and `MYCAREPLAN_TEST_API_ROOT` points every practice, and the web app the
OAuth client is read from, at the mock in `tests/support` (127.0.0.1).
Nothing a test runs opens a window or a dialog.
