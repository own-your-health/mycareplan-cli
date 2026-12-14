//! Where a profile's sign-in at a practice is kept: the one seam that knows.
//!
//! A [`Login`] is the MyCarePlan account's user name and password, the web
//! app's OAuth client, and the tokens the last grant gave. It is kept as one JSON
//! entry per profile and practice, `<storage name>/<org>` (the
//! profile's storage name, which a rename leaves alone), in mycareplan's vault
//! (`pk_cli_auth::vault`, cli-common DESIGN.md §2.5): each entry an
//! encrypted owner-only file under `~/.config/mycareplan/vault/`, all under one
//! key, the keychain item `vault-key` in `piekstra.mycareplan`. A new build of mycareplan
//! asks the keychain once however many sign-ins are stored, and a run with
//! nothing stored reads no keychain item, except `auth login`, which
//! reads the key when an earlier sign-in left one.
//!
//! [`KEYCHAIN_SERVICE_ENV`] is for the tests and the smoke run: while it is
//! set, the vault is under `$XDG_CONFIG_HOME/mycareplan/vault`, which must then be
//! set, and its key is a keychain item of that service. In a build with
//! the feature `test-keys` alone, which no release has, [`TEST_KEYS_ENV`] puts
//! the key in a file beside the vault instead (`TestFileKeys`). No variable
//! moves the key of an installed `mycareplan` into a file. A test's vault is
//! never the owner's, and no test reads or writes the keychain, so none can
//! raise its dialog.

use std::cell::Cell;
use std::path::PathBuf;

use pk_cli_auth::profile::{remove_vault_leftover, store_renewal, vault_leftovers};
use pk_cli_auth::refresh_lock::{RefreshLock, Renewing};
#[cfg(feature = "test-keys")]
use pk_cli_auth::vault::KeyStore;
use pk_cli_auth::vault::{Held, KeyState, QuietLoad, Vault, KEY_UNUSABLE};
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::Secret;
use serde::{Deserialize, Serialize};

use crate::cli::BIN;
use pk_cli_auth::password_guard::PasswordGuard;

/// Names the keychain service holding the vault's key instead of
/// `piekstra.mycareplan`, and moves the vault under `$XDG_CONFIG_HOME`. For the
/// tests and the smoke run only.
pub const KEYCHAIN_SERVICE_ENV: &str = "MYCAREPLAN_KEYCHAIN_SERVICE";

/// With [`KEYCHAIN_SERVICE_ENV`], in a build with the feature `test-keys`: the
/// vault's key in a file beside the vault. Read by no release.
#[cfg(feature = "test-keys")]
pub const TEST_KEYS_ENV: &str = "MYCAREPLAN_TEST_KEYS";

/// A stored sign-in. Everything but the times is a secret; the user name is
/// kept beside them and never printed.
pub struct Login {
    pub username: Secret,
    pub password: Secret,
    /// The web app's OAuth client, read from its script at sign-in.
    pub client_id: Option<Secret>,
    pub client_secret: Option<Secret>,
    pub access_token: Option<Secret>,
    pub refresh_token: Option<Secret>,
    /// When the access token ends, Unix seconds, when the grant said.
    pub expires_at: Option<u64>,
    /// When the account last signed in with its password, RFC 3339 UTC.
    pub signed_in_at: Option<String>,
    /// When a read last went through, RFC 3339 UTC.
    pub used_at: Option<String>,
    /// Whether a run may still send the password by itself.
    pub guard: PasswordGuard,
}

#[derive(Serialize)]
struct EntryOut<'a> {
    username: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_in_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    used_at: Option<&'a str>,
    #[serde(flatten)]
    guard: &'a PasswordGuard,
}

#[derive(Deserialize)]
struct EntryIn {
    username: String,
    password: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    signed_in_at: Option<String>,
    #[serde(default)]
    used_at: Option<String>,
    #[serde(flatten)]
    guard: PasswordGuard,
}

fn kept(v: Option<String>) -> Option<Secret> {
    v.filter(|s| !s.is_empty()).map(Secret::new)
}

/// What tells a sign-in from another one: the account, and when it was signed in
/// with its password.
#[derive(PartialEq, Eq)]
pub struct Seen {
    username: String,
    signed_in_at: Option<String>,
}

impl Login {
    /// This sign-in, to find it again in the vault ([`LoginStore::put_back`]).
    pub fn seen(&self) -> Seen {
        Seen {
            username: self.username.expose().to_string(),
            signed_in_at: self.signed_in_at.clone(),
        }
    }

    fn entry(&self) -> EntryOut<'_> {
        EntryOut {
            username: self.username.expose(),
            password: self.password.expose(),
            client_id: self.client_id.as_ref().map(Secret::expose),
            client_secret: self.client_secret.as_ref().map(Secret::expose),
            access_token: self.access_token.as_ref().map(Secret::expose),
            refresh_token: self.refresh_token.as_ref().map(Secret::expose),
            expires_at: self.expires_at,
            signed_in_at: self.signed_in_at.as_deref(),
            used_at: self.used_at.as_deref(),
            guard: &self.guard,
        }
    }

    /// The sign-in an entry holds; `None` for one with an empty user name or
    /// password.
    fn from_entry(read: EntryIn) -> Option<Login> {
        (!read.username.is_empty() && !read.password.is_empty()).then(|| Login {
            username: Secret::new(read.username),
            password: Secret::new(read.password),
            client_id: kept(read.client_id),
            client_secret: kept(read.client_secret),
            access_token: kept(read.access_token),
            refresh_token: kept(read.refresh_token),
            expires_at: read.expires_at,
            signed_in_at: read.signed_in_at,
            used_at: read.used_at,
            guard: read.guard,
        })
    }
}

/// The sign-ins, one per profile and practice.
pub struct LoginStore {
    vault: Vault,
    /// Held around every write and removal of a sign-in.
    pub lock: RefreshLock,
}

impl LoginStore {
    /// The store every command uses: the vault of `piekstra.mycareplan`, or with
    /// [`KEYCHAIN_SERVICE_ENV`] a test's.
    pub fn open() -> Result<LoginStore, CliError> {
        let vault = match service_override(service_env().as_deref()) {
            None => Vault::for_binary(BIN)?,
            #[cfg(feature = "test-keys")]
            Some(_) if std::env::var_os(TEST_KEYS_ENV).is_some_and(|v| !v.is_empty()) => {
                let dir = test_vault_dir()?;
                Vault::new(
                    TestFileKeys {
                        dir: dir.join("test-keys"),
                    },
                    dir,
                )
            }
            Some(service) => Vault::new(pk_cli_secrets::CredentialStore::new(service), test_vault_dir()?),
        };
        let lock = match hermetic() {
            false => RefreshLock::for_binary(BIN)?,
            true => lock_beside(&vault),
        };
        Ok(LoginStore { vault, lock })
    }

    /// The vault, for `auth reset` (`pk_cli_auth::reset::Reset`) and `auth key`.
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// A store over `vault`: the tests' in-memory one.
    pub fn with_vault(vault: Vault) -> LoginStore {
        let lock = lock_beside(&vault);
        LoginStore { vault, lock }
    }

    /// What is stored for the profile. An entry that can never be read is
    /// [`Held::Lost`], which names the profile and the command that removes it,
    /// never what it holds. A keychain that did not give the key is an error:
    /// the entry is fine, and the same command works later.
    pub fn held(&self, profile: &StoredProfile, org: &str) -> Result<Held<Login>, CliError> {
        let read = |raw: &Secret| {
            let entry = serde_json::from_str::<EntryIn>(raw.expose()).ok();
            Ok(entry.and_then(Login::from_entry))
        };
        let held = self.vault.held(&entry(profile, org), read)?;
        Ok(held.map_lost(|e| remedied(e, profile.name(), org)))
    }

    /// [`held`](Self::held), with a lost entry as an error.
    pub fn get(&self, profile: &StoredProfile, org: &str) -> Result<Option<Login>, CliError> {
        self.held(profile, org)?.into_result()
    }

    /// The sign-in, for a command that reads the account: none stored is
    /// exit 3, with the command that stores one.
    pub fn load(&self, profile: &StoredProfile, org: &str) -> Result<Login, CliError> {
        let name = profile.name();
        self.get(profile, org)?.ok_or_else(|| {
            CliError::Auth(format!("no sign-in is stored for profile `{name}` at `{org}`"))
                .because(Reason::NoCredential)
                .with_remedy(format!(
                    "{BIN} auth login --profile {name} --org {org} --username <USERNAME> --stdin"
                ))
        })
    }

    pub fn put(&self, profile: &StoredProfile, org: &str, login: &Login) -> Result<(), CliError> {
        self.vault
            .put_json(&entry(profile, org), &login.entry())
            .map_err(lost_key)
    }

    /// Whether a sign-in could be stored, asked before one starts: the lock is
    /// free and the keychain gives the vault's key.
    pub fn before_signin(&self) -> Result<(), CliError> {
        self.vault.before_signin().map_err(lost_key)?;
        self.lock.before_signin()
    }

    /// Change the stored sign-in, under the lock and as it is then. Only while it
    /// is the one the command read before (`seen`) and the profile is configured
    /// (`load` reads the profiles as they are now). What another run renewed
    /// meanwhile stays. Whether it wrote.
    pub fn put_back(
        &self,
        load: impl FnOnce() -> Result<Profiles, CliError>,
        profile: &StoredProfile,
        org: &str,
        seen: &Seen,
        change: impl FnOnce(&mut Login),
    ) -> Result<bool, CliError> {
        self.lock.hold(|| match self.get(profile, org)? {
            Some(mut stored) if stored.seen() == *seen => {
                change(&mut stored);
                store_renewal(load, profile, |_| self.put(profile, org, &stored))?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }

    /// One renewal under the lock, so two runs never spend one refresh token or
    /// send one password twice. The stored sign-in is read again there: `due`
    /// says whether it still wants renewing, or another run has done it, and
    /// `grant` renews it in place, with the password as it is stored now. One of
    /// another account is refused with nothing sent, and so is a profile that was
    /// removed. `grant` is also given the write it has to make before it sends the
    /// password (`send_password`). Beside the sign-in, why it could not be stored,
    /// if it could not.
    pub fn renew(
        &self,
        load: impl Fn() -> Result<Profiles, CliError>,
        profile: &StoredProfile,
        org: &str,
        username: &Secret,
        due: impl FnOnce(&Login) -> bool,
        grant: impl FnOnce(&mut Login, &dyn Fn(&Login) -> Result<(), CliError>) -> Result<(), CliError>,
    ) -> Result<(Login, Option<CliError>), CliError> {
        let unstored = Cell::new(None);
        let same = |latest: &Login| Ok(latest.username.expose() == username.expose());
        let put = |login: &Login| store_renewal(&load, profile, |_| self.put(profile, org, login));
        let login = self.lock.renew(
            Renewing::For(&same),
            || self.load(profile, org),
            due,
            |mut latest| {
                load()?.holder(profile)?;
                grant(&mut latest, &put)?;
                unstored.set(put(&latest).err());
                Ok(latest)
            },
        )?;
        Ok((login, unstored.into_inner()))
    }

    /// Delete the profile's sign-in at each of `orgs`, with the lock held, and
    /// name those that had one. By name, not by listing the vault, so it needs
    /// no key: `profiles remove` and `auth logout` work with the key lost and
    /// raise no keychain dialog.
    pub fn delete(&self, profile: &StoredProfile, orgs: &[&str]) -> Result<Vec<String>, CliError> {
        let mut gone = Vec::new();
        for org in orgs {
            if self.vault.remove_entries(profile.storage(), &[org])? > 0 {
                gone.push(org.to_string());
            }
        }
        Ok(gone)
    }

    /// The practices the vault still has a sign-in at for `gone`, a profile that
    /// was removed: stored through another `--config`. `None` when that takes a
    /// keychain dialog, or a key that is lost: a removal asks for neither.
    pub fn kept_elsewhere(&self, gone: &StoredProfile) -> Option<Vec<String>> {
        match self.vault.load_key_quietly().ok()? {
            QuietLoad::Loaded | QuietLoad::Empty | QuietLoad::EmptyLocked => {}
            _ => return None,
        }
        let prefix = gone.storage().entry("");
        let names = self.vault.names().ok()?;
        let at = names.iter().filter_map(|name| name.strip_prefix(&prefix));
        Some(at.map(str::to_string).collect())
    }

    /// The profiles of `profiles` with a sign-in stored for the practice. Reads
    /// no keychain item.
    pub fn profiles_at(&self, profiles: &Profiles, org: &str) -> Result<Vec<String>, CliError> {
        let mut at = Vec::new();
        for name in profiles.names() {
            if self.vault.contains(&entry(&profiles.stored(name)?, org))? {
                at.push(name.to_string());
            }
        }
        Ok(at)
    }

    /// Exit 5 when the keychain is out of reach, where [`delete`](Self::delete)
    /// would refuse. It reads no key.
    pub fn reachable(&self) -> Result<(), CliError> {
        self.vault.reachable()
    }

    /// The vault's part of `profiles leftovers`.
    pub fn leftovers(&self, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
        vault_leftovers(&self.vault, args, &[], found).map_err(lost_key)
    }

    /// Read the vault's key, which the removal of a leftover needs: lost or
    /// not given, nothing of it goes.
    pub fn read_key(&self) -> Result<(), CliError> {
        match self.vault.read_key()? {
            KeyState::Lost(e) => Err(lost_key(e)),
            KeyState::NoEntries | KeyState::Read => Ok(()),
        }
    }

    /// Delete the entries counted in `left`, which no profile has.
    pub fn remove_leftover(&self, left: &Leftover) -> Result<(), CliError> {
        let removed = self.lock.forget(|| remove_vault_leftover(&self.vault, left));
        removed.map(drop).map_err(lost_key)
    }

    /// Remove every sign-in and the vault's key, for every `--config`
    /// (`auth reset`), and say how many entries went. Through the lock, as
    /// every removal is, so a command that is finishing cannot put its sign-in
    /// back.
    pub fn clear(&self) -> Result<usize, CliError> {
        self.lock.forget(|| self.vault.clear())
    }
}

/// The vault's key as an owner-only file, for the black-box tests alone
/// ([`TEST_KEYS_ENV`], in a build with the feature `test-keys`): each `mycareplan` a test runs is a new process
/// on a freshly built binary, which a keychain item would make ask for
/// approval.
#[cfg(feature = "test-keys")]
struct TestFileKeys {
    dir: PathBuf,
}

#[cfg(feature = "test-keys")]
impl TestFileKeys {
    fn path(&self, account: &str) -> PathBuf {
        self.dir.join(account.replace(['/', '\\'], "_"))
    }
}

#[cfg(feature = "test-keys")]
impl KeyStore for TestFileKeys {
    fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
        match std::fs::read_to_string(self.path(account)) {
            Ok(v) => Ok(Some(Secret::new(v))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CliError::Keychain(format!("reading the test key: {e}"))),
        }
    }

    fn set(&self, account: &str, value: &Secret) -> Result<(), CliError> {
        crate::fsutil::write_private(&self.path(account), value.expose().as_bytes())
    }

    fn delete(&self, account: &str) -> Result<bool, CliError> {
        match std::fs::remove_file(self.path(account)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(CliError::Keychain(format!("removing the test key: {e}"))),
        }
    }
}

/// The vault entry of a profile's sign-in at a practice.
fn entry(profile: &StoredProfile, org: &str) -> String {
    profile.storage().entry(org)
}

/// A lost entry's error with mycareplan's own command as its remedy.
fn remedied(e: CliError, profile: &ProfileName, org: &str) -> CliError {
    match e.reason() {
        Some(KEY_UNUSABLE) => lost_key(e),
        _ => e.with_remedy(format!(
            "{BIN} auth logout --profile {profile} --org {org}, then sign in again"
        )),
    }
}

/// The error of a lost key, naming mycareplan's own way out.
pub fn lost_key(e: CliError) -> CliError {
    match e.reason() {
        Some(KEY_UNUSABLE) => e.with_remedy(format!(
            "{BIN} auth reset removes every sign-in and the key, for every --config; then sign in again"
        )),
        _ => e,
    }
}

/// Whether [`KEYCHAIN_SERVICE_ENV`] points the store elsewhere: a test or
/// the smoke run.
pub fn hermetic() -> bool {
    service_override(service_env().as_deref()).is_some()
}

/// A test's vault: under `$XDG_CONFIG_HOME/mycareplan`, which must be set, so a test
/// never opens the owner's `~/.config/mycareplan/vault`.
fn test_vault_dir() -> Result<PathBuf, CliError> {
    match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(base) => Ok(PathBuf::from(base).join(BIN).join("vault")),
        None => Err(CliError::Usage(format!(
            "{KEYCHAIN_SERVICE_ENV} is for tests and goes with XDG_CONFIG_HOME, so a test's vault is never the \
             owner's"
        ))),
    }
}

/// The variable's value. One that is not UTF-8 still counts as set, so it
/// never falls back to the real service.
fn service_env() -> Option<String> {
    std::env::var_os(KEYCHAIN_SERVICE_ENV).map(|v| v.to_string_lossy().into_owned())
}

/// A blank value names no service.
fn service_override(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// A test's lock, beside its vault.
fn lock_beside(vault: &Vault) -> RefreshLock {
    RefreshLock::at(vault.dir().join("../token-refresh.lock"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_auth::vault::MemoryKeys;
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mycareplan-session-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("vault")
    }

    /// A profile a release from before storage names added.
    fn stored(name: &str) -> StoredProfile {
        let p: Profiles = serde_json::from_str(&format!(r#"{{"{name}":{{}}}}"#)).unwrap();
        p.stored(&ProfileName::parse(name).unwrap()).unwrap()
    }

    fn home() -> StoredProfile {
        stored("home")
    }

    fn dummy() -> Login {
        Login {
            username: Secret::new("dummy-user"),
            password: Secret::new("dummy-password"),
            client_id: Some(Secret::new("dummy-client")),
            client_secret: Some(Secret::new("dummy-client-secret")),
            access_token: Some(Secret::new("dummy-access")),
            refresh_token: Some(Secret::new("dummy-refresh")),
            expires_at: Some(1_700_000_000),
            signed_in_at: Some("2026-01-02T03:04:05Z".into()),
            used_at: None,
            guard: Default::default(),
        }
    }

    #[test]
    fn a_blank_service_names_none() {
        assert_eq!(service_override(None), None);
        assert_eq!(service_override(Some("  ")), None);
        assert_eq!(
            service_override(Some("piekstra.mycareplan.hermetic-tests")),
            Some("piekstra.mycareplan.hermetic-tests")
        );
    }

    /// One entry per profile and practice; nothing stored reads no key, and
    /// no secret is on disk in the clear.
    #[test]
    fn each_profile_and_practice_has_its_own_entry() {
        let dir = temp_dir("entries");
        let keys = Arc::new(MemoryKeys::new());
        let store = LoginStore::with_vault(Vault::new(keys.clone(), &dir));
        let work = stored("work");
        assert!(store.get(&home(), "clinic").unwrap().is_none());
        assert_eq!(keys.reads(), 0, "nothing stored, nothing read");
        assert_eq!(entry(&home(), "clinic"), "home/clinic");

        store.put(&home(), "clinic", &dummy()).unwrap();
        let read = store.get(&home(), "clinic").unwrap().unwrap();
        assert_eq!(read.username.expose(), "dummy-user");
        assert_eq!(read.password.expose(), "dummy-password");
        assert_eq!(read.access_token.as_ref().map(Secret::expose), Some("dummy-access"));
        assert_eq!(read.expires_at, Some(1_700_000_000));
        assert!(store.get(&work, "clinic").unwrap().is_none());
        assert!(store.get(&home(), "other").unwrap().is_none());
        let both: Profiles = serde_json::from_str(r#"{"home":{},"work":{}}"#).unwrap();
        let reads = keys.reads();
        assert_eq!(store.profiles_at(&both, "clinic").unwrap(), ["home"]);
        assert!(store.profiles_at(&both, "other").unwrap().is_empty());
        assert_eq!(keys.reads(), reads);

        for file in std::fs::read_dir(&dir).unwrap() {
            let path = file.unwrap().path();
            if path.is_dir() {
                continue;
            }
            let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
            assert!(!text.contains("dummy-password") && !text.contains("JSESSIONID"));
        }
        assert_eq!(store.delete(&home(), &["clinic", "other"]).unwrap(), ["clinic"]);
        assert!(store.delete(&home(), &["clinic"]).unwrap().is_empty());
        assert!(store.load(&home(), "clinic").err().unwrap().is_auth());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_unreadable_entry_is_named_not_quoted() {
        let dir = temp_dir("unreadable");
        let vault = Vault::new(MemoryKeys::new(), &dir);
        vault
            .put("home/clinic", &Secret::new(r#"{"token":"dummy_secret"}"#))
            .unwrap();
        vault
            .put("work/clinic", &Secret::new(r#"{"username":"","password":"x"}"#))
            .unwrap();
        let store = LoginStore::with_vault(vault);
        for name in ["home", "work"] {
            let e = store.get(&stored(name), "clinic").err().unwrap();
            assert_eq!(e.reason(), Some(Reason::CredentialUnreadable), "{name}");
            assert!(!e.to_string().contains("dummy"), "{e}");
            assert!(
                e.remedy()
                    .unwrap()
                    .contains(&format!("auth logout --profile {name} --org clinic")),
                "{e}"
            );
        }
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    /// A rename moves no sign-in, and a profile added again under a name does
    /// not find the one of the earlier profile.
    #[test]
    fn a_sign_in_follows_its_profile_through_a_rename() {
        let dir = temp_dir("rename");
        let store = LoginStore::with_vault(Vault::new(MemoryKeys::new(), &dir));
        let name = |n: &str| ProfileName::parse(n).unwrap();
        let mut profiles: Profiles = serde_json::from_str(r#"{"home":{}}"#).unwrap();
        store.put(&home(), "clinic", &dummy()).unwrap();
        profiles.rename(&name("home"), &name("work")).unwrap();
        let renamed = profiles.stored(&name("work")).unwrap();
        assert!(store.get(&renamed, "clinic").unwrap().is_some());

        assert!(profiles.add(name("home")));
        let again = profiles.stored(&name("home")).unwrap();
        assert!(store.get(&again, "clinic").unwrap().is_none());
        store.put(&again, "clinic", &dummy()).unwrap();
        assert!(store.delete(&again, &["clinic"]).unwrap().len() == 1);
        assert!(store.get(&renamed, "clinic").unwrap().is_some());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    /// What a command made of a sign-in goes back only over that one: not over
    /// a newer one of the same account, nor another account's, and not for a
    /// profile that was removed.
    #[test]
    fn a_write_back_is_only_for_the_sign_in_that_was_read() {
        let dir = temp_dir("back");
        let store = LoginStore::with_vault(Vault::new(MemoryKeys::new(), &dir));
        let profiles: Profiles = serde_json::from_str(r#"{"home":{}}"#).unwrap();
        let used = |login: Login, at: &str| Login {
            used_at: Some(at.into()),
            ..login
        };
        let back = |load: &Profiles, at: &str| {
            store.put_back(
                || Ok(load.clone()),
                &home(),
                "clinic",
                &dummy().seen(),
                |l| {
                    l.used_at = Some(at.into());
                },
            )
        };
        let at = || store.get(&home(), "clinic").unwrap().and_then(|l| l.used_at);

        store.put(&home(), "clinic", &dummy()).unwrap();
        assert!(back(&profiles, "1").unwrap());
        assert_eq!(at().as_deref(), Some("1"));
        // What another run renewed meanwhile, with the same sign-in, stays.
        let renewed = Login {
            refresh_token: Some(Secret::new("their-refresh")),
            ..used(dummy(), "1")
        };
        store.put(&home(), "clinic", &renewed).unwrap();
        assert!(back(&profiles, "1").unwrap());
        let now = store.get(&home(), "clinic").unwrap().unwrap();
        assert_eq!(now.refresh_token.unwrap().expose(), "their-refresh");
        assert!(back(&Profiles::new(), "2").is_err());
        assert_eq!(at().as_deref(), Some("1"));

        let newer = Login {
            signed_in_at: Some("2026-01-03T00:00:00Z".into()),
            ..dummy()
        };
        let other = Login {
            username: Secret::new("someone-else"),
            ..dummy()
        };
        for login in [newer, other] {
            store.put(&home(), "clinic", &used(login, "theirs")).unwrap();
            assert!(!back(&profiles, "3").unwrap());
            assert_eq!(at().as_deref(), Some("theirs"));
        }
        store.lock.forget(|| store.delete(&home(), &["clinic"])).unwrap();
        assert!(!back(&profiles, "4").unwrap());
        assert!(at().is_none());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    /// A run goes on only as the account it started for, and only for a profile
    /// that is still there: another account's stored sign-in is refused before
    /// anything is asked of it or sent, and so is a removed profile's.
    #[test]
    fn a_run_never_takes_another_accounts_sign_in() {
        let dir = temp_dir("account");
        let store = LoginStore::with_vault(Vault::new(MemoryKeys::new(), &dir));
        let there = || Ok(serde_json::from_str(r#"{"home":{}}"#).unwrap());
        let mine = dummy().username;
        let other = Login {
            username: Secret::new("someone-else"),
            ..dummy()
        };
        store.put(&home(), "clinic", &other).unwrap();
        let e = store
            .renew(
                there,
                &home(),
                "clinic",
                &mine,
                |_| panic!("looked at another account's sign-in"),
                |_, _| panic!("sent something as another account"),
            )
            .map(drop)
            .unwrap_err();
        assert_eq!((e.exit_code(), e.reason()), (3, Some(Reason::AccountMismatch)), "{e}");
        let kept = store.get(&home(), "clinic").unwrap().unwrap();
        assert_eq!(kept.username.expose(), "someone-else");

        store.put(&home(), "clinic", &dummy()).unwrap();
        let gone = store.renew(
            || Ok(Profiles::new()),
            &home(),
            "clinic",
            &mine,
            |_| true,
            |_, _| panic!("sent something for a removed profile"),
        );
        assert!(gone.is_err());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    /// `profiles leftovers` lists and deletes sign-ins no profile has, and
    /// leaves a configured profile's.
    #[test]
    fn leftovers_are_sign_ins_no_profile_has() {
        let dir = temp_dir("leftovers");
        let store = LoginStore::with_vault(Vault::new(MemoryKeys::new(), &dir));
        let config: Profiles = serde_json::from_str(r#"{"home":{}}"#).unwrap();
        for name in ["home", "work"] {
            store.put(&stored(name), "clinic", &dummy()).unwrap();
        }
        let list = || {
            let mut found = Leftovers::new(BIN, &config).unwrap();
            store.leftovers(&LeftoversArgs::default(), &mut found).unwrap();
            found.list().leftovers
        };
        assert_eq!(list().len(), 1);
        assert_eq!((list()[0].storage_name.as_str(), list()[0].entries), ("work", 1));
        store.remove_leftover(&list()[0]).unwrap();
        assert!(list().is_empty());
        assert!(store.get(&home(), "clinic").unwrap().is_some());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }
}
