# Security

Report a vulnerability privately through GitHub's "Report a vulnerability"
(Security tab), not in an issue.

## What mycareplan touches

- Contacts no server except GitHub, for `self-update`; the web app,
  `https://web.my-care-plan.com`, for its sign-in page and script (no
  credential sent); and the configured API, only under its root, on
  `my-care-plan.com` alone (checked when the practice is added and again
  before every request). No redirect is followed.
- Sends to the API: the password and refresh grants to `/oauth/v2/token`
  under the web app's OAuth client, and GET requests with the access token.
  `mycareplan api` is held to GET, under the API's root, checked before
  anything is sent.
- Stores one vault entry per profile and practice, `<storage name>/<org>`: the
  user name, the password, the web app's OAuth client, the access and
  refresh tokens, when the access token ends, and two times. Beside them is what
  came of the last try of the password when it did not sign in: why, when, and a
  random id of that password, neither the password nor a hash of it. The vault
  (`pk_cli_auth::vault`) is encrypted owner-only files under
  `~/.config/mycareplan/vault/`, with one key in the keychain (service
  `piekstra.mycareplan`, account `vault-key`). A secret never goes on a
  command line or into a log, and no error quotes an answer's body; a refused
  sign-in names the OAuth error code alone.
- The config file (`0600`) holds the profile names, their storage names and the practices' API
  addresses: no secret, no user name, no record.
  The first storage name written to it leaves a copy of the file as it was
  beside it, `config.json.before-storage-names` (`0600` too), for going back to
  a release before; it holds the same kind of content.
- A release build keeps the vault's key only in the keychain. The tests' key in a
  file (`MYCAREPLAN_TEST_KEYS`) is in a build with the feature `test-keys` alone, which
  no release has: `make smoke` checks that the binary does not hold the variable.
- Every write and removal of a sign-in holds one lock,
  `~/.config/mycareplan/token-refresh.lock`. A renewal reads the stored sign-in
  again under it, and one for another account is refused with nothing sent.
- The stored password is not sent again by itself once MyCarePlan refuses it or
  asks for a code, and after a try with no readable answer only once more, 15
  minutes later. OAuth's other own errors, a 429, a 5xx and no connection do not
  judge the password, and a later command sends it again. Any other answer
  mycareplan does not know counts like no answer.
- `auth logout` and `profiles remove` remove what they name and need no vault
  key. With the keychain out of reach both stop with nothing removed. `auth
  reset` removes every sign-in and the vault key, for every `--config`, since
  all of them share the vault. `profiles leftovers` lists what is kept under a
  storage name that no profile in the config has, and `--remove` deletes it
  after asking. MyCarePlan is not told of a removal.
- A keychain dialog that is denied stops `auth login` before the password is
  read, with nothing changed. While it is open, the command waits at a
  terminal; without one it waits 60 seconds and ends with exit 3
  (`key_not_read`), nothing changed.

## What mycareplan never does

- Changes anything at the practice: no message, form, signature, payment,
  appointment or setting.
- Sends a record or its contents anywhere but stdout, a file or directory
  you name, or, for `documents download` without `-o`, the current
  directory.
- Takes a password on the command line.

## Tests

`MYCAREPLAN_KEYCHAIN_SERVICE` (tests and `make smoke` only) moves the vault
under `$XDG_CONFIG_HOME`, its key that service's keychain item; with
`MYCAREPLAN_TEST_KEYS`, in a build with the feature `test-keys` alone, the key
is a file there, so no test reads or writes the keychain, and `MYCAREPLAN_TEST_API_ROOT` points every practice and
the web app at a server on this machine; both are ignored unless that
variable is set, and the override accepts only a loopback address.
