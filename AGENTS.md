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
| `src/password_guard.rs` | What came of the last try of the stored password, and whether a run may send it |
| `src/reauth.rs` | One renewal per run. Goes at the next cli-common pin |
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

Every command that uses a sign-in needs `--profile` and `--org`
(`pk_med_records::require_profile`, medical-common DESIGN.md §1.1). There is no
default, no environment variable names one, and a lone one is never picked: a
missing one is exit 2 naming the configured ones.

The vault entry is `<storage name>/<org>` (`StoredProfile::storage()`), never the
profile's name, which a rename changes. Every write and removal of a sign-in
goes through `LoginStore::lock`, which is not re-entrant. A read stores its time
with `put_back` only, which changes the entry as it is stored then: its tokens
can be newer than the read's. `auth
login` stops with nothing changed when `held` returns an error: the keychain did
not give the key. `auth logout`, `profiles remove` and `auth reset` remove
without reading an entry and need no key; removing a leftover reads the key
first.

## The API

Read `docs/api.md` before changing a request. A refused password counts toward
the account's lock: never retry a refused sign-in without a person (only `auth
retry` does, after asking or with `--force`), and renew at most once per command
(`Reader`, `src/reauth.rs`), failed or not.

A renewal runs inside `LoginStore::renew`, which reads the stored sign-in again
under the lock. The stored password goes through `send_password` only
(`src/password_guard.rs`, which knows no portal): it is on record before it is
sent, and a try that did not sign in stops the next run. After a first try with
no readable answer a command sends it once more, 15 minutes later; a try that
was not judged stops nothing. `Client::password_grant` says what an answer
means. A new error of the portal is `Unsigned::untried` only when it shows that
the password was not judged.

## Tests are offline, always

`cargo test` and `make verify` reach no server and no keychain:
`MYCAREPLAN_KEYCHAIN_SERVICE` makes the vault a test one with its key in a
file, and `MYCAREPLAN_TEST_API_ROOT` points every practice, and the web app the
OAuth client is read from, at the mock in `tests/support` (127.0.0.1).
Nothing a test runs opens a window or a dialog.

`tests/profile_required.rs` has every command, with whether it needs a login
(pk-med-records' `command_tests!`). A new command is added to its table.
