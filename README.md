# mycareplan

Unofficial; not affiliated with or endorsed by Qure4u or any practice.

`mycareplan` signs in to Qure4u's MyCarePlan as you and reads what the app
shows you, for [medrec](https://github.com/own-your-health/medrec-cli)
(`medrec import --from mycareplan`) or for files you keep yourself: the
documents you signed (consents, policies, intake forms, as PDFs), your
messages with the practice, your appointments and your vitals. It is
read-only: apart from signing in, it sends GET requests alone, and nothing
it does changes anything at the practice.

## Who it is for

Anyone whose medical practice uses MyCarePlan for check-in, forms and
messages. Practices brand it as their own app ("<Practice> CarePlan" in the
app stores); the practice's website links its web version,
`https://web.my-care-plan.com`. If you can sign in there, `mycareplan` can
read your account.

You need:

- the MyCarePlan account's user name and password. The user name is the one
  you chose when you registered, which is not always your email address. On
  the sign-in page, "Get help accessing your account" sends a forgotten one;
- macOS (the release builds are tested there) or Linux, where the vault's
  key goes into the desktop's Secret Service keyring.

An account with two-factor sign-in turned on is not supported yet: sign-in
stops with exit 3 and says so.

## The site's terms

Qure4u's Platform and Services Terms of Use forbid reaching the platform
with "scripts, bots, spiders, scraper, crawlers, data mining tools or the
like" other than Qure4u's own software or an ordinary web browser, forbid
reverse engineering it, and say Qure4u may investigate and prosecute
violations. `mycareplan` is such a program, built by reading the web app's
own requests. In plain words: using it can breach those terms, and Qure4u
may close the account if it does. The terms are at
<https://www.qure4u.com/end-user-terms-of-service/>; read them and decide
for yourself before using it.

## Install

From a release (macOS arm64 and x86_64, Linux x86_64):

```sh
gh release download --repo own-your-health/mycareplan-cli --pattern 'mycareplan-aarch64-apple-darwin.tar.gz*'
shasum -a 256 -c mycareplan-aarch64-apple-darwin.tar.gz.sha256
tar xzf mycareplan-aarch64-apple-darwin.tar.gz && mv mycareplan ~/.local/bin/
```

From source: `make install` (Rust 1.89 or later).

## Quick start

```sh
# 1. A profile per person's MyCarePlan account, named as you like.
mycareplan profiles add alex

# 2. The practice, by a name of your own.
mycareplan orgs add clinic

# 3. Sign in. The password comes from stdin, an environment variable,
#    1Password, or a prompt; never from the command line.
mycareplan auth login --profile alex --org clinic --username <USER NAME> --stdin
#    or: mycareplan auth login ... --username-op op://Vault/Item/username --op op://Vault/Item/password

# 4. Read.
mycareplan documents list --profile alex --org clinic
mycareplan records export --profile alex --org clinic --ndjson > /dev/null
#    or straight into medrec: medrec import --from mycareplan ...
```

Every command that uses a sign-in takes `--profile` and `--org`. Neither has a
default, no environment variable names one, and a lone profile or practice is
never picked for you.

## What needs a person, and how long a sign-in lasts

- Making the MyCarePlan account, and its user name and password, is yours.
- `mycareplan auth login` needs nothing more. It stores the user name and
  password in mycareplan's vault with the session's tokens. The access token
  lasts about an hour; the next command renews it by itself with the refresh
  token, or signs in again with the stored password. A sign-in therefore
  lasts until the password changes.
- Failed sign-ins can lock an account, so mycareplan stops sending the stored
  password by itself once MyCarePlan refuses it, asks for a code, or twice in a
  row gives no answer mycareplan understands (the second time at least 15 minutes
  after the first). Commands are exit 3 then. A rate limit, a server error or no connection
  does not count.
  `auth status` says what happened. `auth login --overwrite` stores the
  account's current password and goes on; `auth retry` sends the stored one once
  more.

## Commands

| Command | What it does |
|---|---|
| `profiles list\|add\|rename\|remove\|leftovers` | The logins, and what is kept that no profile has (`profile-list/v1`, `profile-change/v1`, `profile-leftovers/v1`, `profile-leftover-removed/v1`). Removing one removes its stored sign-ins |
| `orgs list\|add\|remove` | The practices (`org-list/v1`) |
| `auth key` | read the vault's key past every cache and say whether macOS asked (auth-key/v1); no profile. Run it once at the screen after an install or an update and choose "Always Allow"; `--no-dialog` then checks, exit 0 when the next read raises no dialog, exit 3 when it would |
| `auth login\|status\|retry\|logout\|reset` | The stored sign-in per profile and practice. `status --json` says whether it renews by itself, and has in `password_block` the last try of the stored password that did not sign in (`reason`, `at`, and `again_at` where a command may try once more). `authenticated` is false while that holds the password back and the token has ended; after `again_at` it does not. `retry` asks, then sends the stored password once more (`auth-retry/v1`). With nothing to retry it sends nothing, is exit 0 and prints `"sent": false`; `signed_in` then says only that a sign-in is stored, not that the password was accepted |
| `patients list` | The login's patient, under an id mycareplan derives from the account (`patient-list/v1`) |
| `records export --ndjson [--since D]` | Past appointments as `Encounter`s, vitals as `Observation`s, the messages as a text transcript, every other list as JSON and every signed document's PDF, as `records-stream/v1`. `--since` bounds the dated records |
| `documents list` | The lists, then the signed documents, newest first (`document-list/v1`); `--since`, `--until`, `--limit` |
| `documents download <ID> [-o <FILE>\|-]`, `--all [-o <DIR>]` | Save one or every one (`document-download/v1`, `document-download-batch/v1`); alias `get` |
| `api GET <PATH>` | One read on the API as the profile; the answer as the API sends it |
| `config path\|show`, `info`, `completions`, `self-update` | As in every family CLI |

`--json` gives one JSON document per command.

| Exit code | When |
| --- | --- |
| 0 | ok |
| 1 | other errors. `auth retry` when another command tried or stored a password while it was asking (`error.reason` is `password_state_changed`; nothing was sent). From the keychain: the vault's key is lost (`mycareplan auth reset`), what is stored does not read (`mycareplan auth logout`), or the key was not given: its dialog was denied, or the keychain is locked with nobody to ask (`error.reason` is `key_not_read`; nothing is lost, so run the command again and allow it), for every command but `auth key`. At a terminal the command waits while the dialog is open; without one it waits 60 seconds and is exit 3 (`key_not_read`): do not run it again at once, since each run raises another dialog; answer it, or run `mycareplan auth key` at the screen. `MYCAREPLAN_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none |
| 2 | usage |
| 3 | no sign-in is stored, or MyCarePlan refused it. `error.reason` is `password_refused`, `password_needs_person` or `password_outcome_unknown` when an earlier try of the stored password stops this command: nothing was sent. The first two are also the reasons when this command's own try, or `auth login`, gets that answer. `account_mismatch`: the profile was signed in as another account while the command ran; nothing was sent. Also `auth key` without the key (`error.reason` is `key_not_read`: a denied dialog, `--no-dialog` when one is needed, `--wait` ran out), `profiles leftovers --no-dialog` when a dialog is needed, its `--wait` run out, and any read of the key without a terminal past its wait |
| 4 | not found |
| 5 | MyCarePlan or the network failed; the keychain is out of reach (`error.reason` is `keychain_unreachable`: the process outlived its login session, or runs with another HOME); or another mycareplan held the lock on the stored sign-ins for too long. After that last one `auth logout` has deleted the sign-in: run it again to finish |
| 6 | a command that asks first (`auth retry`, `auth reset`, `profiles remove`, `profiles leftovers --remove`) without a terminal to ask on and without `--force` |

A key that was not given is exit 1 from every command but `auth key`, and exit 3
from `auth key` (cli-common's `auth key` contract, DESIGN.md §1.4). A script that
must tell "allow the keychain's dialog" from "sign in again" reads
`error.reason`: `key_not_read` is the dialog, whatever the exit code.

`records export --ndjson` that fails before its stream begins prints the error
line, then its `--json` error document (`{"error": {code, message, reason?,
remedy?}}`) as the last line of stderr, so medrec reads why; stdout stays empty.

Past appointments become FHIR `Encounter`s and vitals of known kinds become
`Observation`s with LOINC codes. The messages are one plain-text transcript.
Every list except the messages is also kept whole as the API answers it, so
an appointment or vitals row that does not map is not lost. The messages are
kept only as the transcript, with each message's attachments counted, not
exported.

## Where things are kept

- Config (`mycareplan config path`): the profiles and the practices. No
  secret, user name or record.
- Vault: `~/.config/mycareplan/vault/`, one encrypted owner-only file per
  profile and practice holding the user name, password, the web app's OAuth
  client and the tokens, sealed with one key in the OS keychain
  (`piekstra.mycareplan`, item `vault-key`). A new build of mycareplan asks
  the keychain once.
- `mycareplan` sends the password and tokens only to the configured API on
  `my-care-plan.com`.

### Profiles

What mycareplan keeps for a profile is a sign-in per practice, the vault entry `<storage name>/<practice>`.

A storage name is a profile's own and never changes: the name the profile was
added with, or for one added since `profiles rename` came, that name and 16
random hex digits (`storage_name` in the config). So a profile removed and
added again, or a config made anew, starts signed out.

`profiles leftovers` lists what is kept that no profile in this config has, and
`--remove <STORAGE_NAME>` deletes one after asking. Another `--config` of yours
may still use a listed one.

`medrec refresh` finds a source's login by the profile's name. After a rename,
bind the source again: `medrec --profile <FOLDER> refresh add --source <ID>
--provider-profile <NEW NAME>`.

A command renews its sign-in under a lock and reads the stored one again there,
so it takes what another command renewed meanwhile, a new password included, and
two never spend one refresh token. After a read it stores the time of the read
and nothing else, not over another sign-in and not for a profile that was
removed meanwhile; then it says nothing. When storing fails for another reason,
such as a lock held too long, the command goes on with a warning.

`profiles remove` removes the profile's sign-ins at the practices in this
config. One stored through another `--config`, at a practice this one does not
have, stays: the command says so, and `profiles leftovers` lists it.

### Upgrading

To 0.4.0 (cli-common v0.57.0, medical-common v0.6.21), nothing to do for
sign-ins. Scripts change where they relied on one of these:

- `auth reset` is cli-common's: `auth-reset/v1` counts what went as
  `entries_removed`, and as `sessions_removed`; `removed` is gone. It gives
  `ended_at_provider: false` too, and `entries_of_no_profile` where the names
  read without a dialog.
- A command that nobody watches no longer waits for ever for the keychain:
  without a terminal it ends after 60 seconds with exit 3 (`key_not_read`). Do
  not run it again at once, since each run raises another dialog: answer it, or
  run `mycareplan auth key` at the screen and choose Always Allow.
  `MYCAREPLAN_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none.
- A missing, unknown or malformed `--profile` has a reason in the JSON error:
  `profile_required`, `profile_unknown`, `profile_invalid`. Exit 2, as before.
- `MYCAREPLAN_KEYCHAIN_SERVICE` no longer puts the vault's key in a file: in a
  release build that service's key is a keychain item.
- New: `auth key`, and the error document at the end of stderr of an export
  that failed before its stream began.

Going back: the first `profiles add` or `rename` of this release keeps the
config as it was, in `config.json.before-storage-names`. To return to 0.3.0,
install it and put that file in the place of `config.json`. Profiles added
since are not in it.

From 0.2.x:

Nothing to do for sign-ins: the profiles you have keep their names,
sign-ins and settings. Scripts change where they relied on one of these:

- `MYCAREPLAN_PROFILE` is not read. Pass `--profile`.
- `profiles add` and `profiles remove` print `profile-change/v1`.
- `profiles add` of a configured profile is exit 2 (it was 0), and `profiles
  remove` of one that is not is exit 2 (it was 4). A setup step that may run
  twice checks `profiles list --json` first.
- `profiles remove` removes the sign-ins at the practices in this config, and
  says when one stays. It removed every one of the profile's.
- A keychain that is out of reach (the process outlived its login session, or
  runs with another HOME) is exit 5 (it was 1), with `error.reason`
  `keychain_unreachable`. A vault key that was not given is exit 1 as before,
  now with `error.reason` `key_not_read`.
- `MYCAREPLAN_ORG` is not read either. Pass `--org`.
- `auth login` asks the keychain before it reads the password.
- A read whose renewed sign-in could not be stored succeeds with a warning. It
  failed.
- `error.reason` `second_factor` is now `password_needs_person`. A refused
  password has `password_refused`; it had no reason. Both stay exit 3, from `auth
  login` too.
- `records export` ends incomplete and `documents download --all` stops, both
  with exit 5, when the renewal fails partway for another reason than a refusal
  (a server error, no connection). They skipped what was left and were exit 0.
- `auth status --json`: `authenticated` and `renews` are false once the stored
  password is held back and the token has ended. They were true whenever a sign-in
  was stored.
- A stored password that MyCarePlan refused, or asked a code for, is not sent
  again by the next command. Each one sent it again, which could lock the account. Going back to v0.2.0
  does that again.

Going back to v0.2.0 works until a profile is added or renamed. After that
v0.2.0 refuses the config (exit 1, "was written by a newer version") and
changes nothing. Before going back, remove each profile added since and rename
each renamed one back, with this release. A profile removed for this is added
and signed in again there.

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General Public License,
version 3 only (AGPL-3.0-only); see LICENSE.
