//! `auth login`, `auth status`, `auth logout` and `auth reset`, what
//! `profiles remove` removes, and [`Reader`]: reads on the API that renew
//! the access token by themselves, with the refresh token or, when that is
//! refused, the stored password.
//!
//! A sign-in is kept through [`LoginStore`], which alone knows where.

use std::cell::Cell;
use std::io::Write;
use std::time::Duration;

use pk_cli_auth::profile::store_signin;
use pk_cli_auth::vault::{Held, KEY_UNUSABLE};
use pk_cli_auth::{AuthLogin, AuthMethod, AuthStatus};
use pk_cli_config::profile::command::DropEntry;
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{confirm, output, CliError};
use pk_cli_secrets::{OnePassword, Secret};
use serde_json::json;

use crate::api::{self, dup, Answer, Client, OauthClient, Tokens};
use crate::app::configured;
use crate::cli::{LoginCmd, BIN};
use crate::orgs::Org;
use crate::password_guard::{send_password, PasswordBlock, PasswordGuard, Sender, Why};
use crate::reauth::RunRenewal;
use crate::session::{self, Login, LoginStore, Seen};

/// For the tests and the smoke run only, with [`session::KEYCHAIN_SERVICE_ENV`]
/// set: every practice's API root, and the web app the OAuth client is read
/// from, are this address instead (a test server on this machine). Ignored
/// otherwise.
pub const TEST_API_ENV: &str = "MYCAREPLAN_TEST_API_ROOT";

/// Renew the access token this long before it ends.
const EARLY_SECS: u64 = 60;

fn test_root() -> Result<Option<String>, CliError> {
    if !session::hermetic() {
        return Ok(None);
    }
    let Some(root) = std::env::var(TEST_API_ENV).ok().filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    let u = url::Url::parse(&root).map_err(|_| CliError::Usage(format!("{TEST_API_ENV} is not a URL")))?;
    let loopback = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    };
    if !loopback {
        return Err(CliError::Usage(format!(
            "{TEST_API_ENV} must be a server on this machine"
        )));
    }
    Ok(Some(root.trim_end_matches('/').to_string()))
}

/// The root a practice's API is read at: its configured API, or under the
/// tests' override a loopback test server.
pub fn root_of(org: &Org) -> Result<String, CliError> {
    Ok(test_root()?.unwrap_or_else(|| org.api.as_str().to_string()))
}

/// The web app the OAuth client is read from.
fn web_root() -> Result<String, CliError> {
    Ok(test_root()?.unwrap_or_else(|| api::WEB_APP.to_string()))
}

/// Whether reads go to a test server (the hermetic override), where a plain
/// file of records may be written.
pub fn test_api() -> bool {
    test_root().ok().flatten().is_some()
}

fn expires_at(t: &Tokens) -> Option<u64> {
    t.expires_in.map(|s| crate::time::now() + s)
}

// ----------------------------------------------------------------- login

/// `auth login`. `load` reads the profiles as they are now: a sign-in whose
/// profile was removed meanwhile stores nothing.
pub fn login(
    cmd: &LoginCmd,
    signed_in: &StoredProfile,
    org_name: &str,
    org: &Org,
    json: bool,
    quiet: bool,
    load: impl Fn() -> Result<Profiles, CliError>,
) -> Result<(), CliError> {
    login_in(&LoginStore::open()?, cmd, signed_in, org_name, org, json, quiet, load)
}

/// [`login`], into `store`.
#[allow(clippy::too_many_arguments)]
fn login_in(
    store: &LoginStore,
    cmd: &LoginCmd,
    signed_in: &StoredProfile,
    org_name: &str,
    org: &Org,
    json: bool,
    quiet: bool,
    load: impl Fn() -> Result<Profiles, CliError>,
) -> Result<(), CliError> {
    let profile = signed_in.name();
    if cmd.username_op.is_none() && cmd.username.as_deref().is_none_or(|u| u.trim().is_empty()) {
        return Err(CliError::Usage(
            "pass --username <USERNAME> or --username-op <REFERENCE>".into(),
        ));
    }
    // The keychain before a secret is read: what could not be stored is not
    // asked for, and no sign-in is spent on it.
    store.before_signin()?;
    let stored = !matches!(store.held(signed_in, org_name)?, Held::Nothing);
    if stored && !cmd.overwrite {
        return Err(CliError::Usage(format!(
            "a sign-in is already stored for profile `{profile}` at `{org_name}`; pass --overwrite to replace it \
             (`{BIN} auth logout --profile {profile} --org {org_name}` removes it)"
        )));
    }
    let op = OnePassword::new();
    let username = match (&cmd.username, &cmd.username_op) {
        (Some(u), None) if !u.trim().is_empty() => Secret::new(u.trim().to_string()),
        (None, Some(reference)) => op.read(reference)?,
        _ => unreachable!("checked above"),
    };
    if username.is_empty() {
        return Err(CliError::Usage("the user name is empty".into()));
    }
    let password = cmd.password.read_with_op(&cmd.op, &op, Some("MyCarePlan password"))?;
    if password.is_empty() {
        return Err(CliError::Usage("the password is empty".into()));
    }
    let oauth = api::discover_client(&web_root()?)?;
    let client = Client::new(&root_of(org)?)?;
    let tokens = client
        .password_grant(&oauth, &username, &password)
        .map_err(|unsigned| unsigned.error)?;
    let now = crate::time::now_rfc3339();
    let login = Login {
        username,
        password,
        client_id: Some(oauth.id),
        client_secret: Some(oauth.secret),
        expires_at: expires_at(&tokens),
        access_token: Some(tokens.access),
        refresh_token: tokens.refresh,
        signed_in_at: Some(now.clone()),
        used_at: Some(now),
        guard: PasswordGuard::for_new_password()?,
    };
    store_signin(&store.lock, load, signed_in, |_| store.put(signed_in, org_name, &login))?;
    if !quiet {
        eprintln!("signed in; the sign-in is stored for profile `{profile}` at `{org_name}`");
    }
    if json {
        output::json(&AuthLogin::stored(true).to_json());
    }
    Ok(())
}

/// The command that stores a password again.
fn sign_in_again(profile: &ProfileName, org: &str) -> String {
    format!("{BIN} auth login --overwrite --profile {profile} --org {org} --username <USERNAME> --stdin")
}

/// What a person can do about `block`.
fn way_on(profile: &ProfileName, org: &str, block: &PasswordBlock) -> String {
    let new = sign_in_again(profile, org);
    let retry = format!("{BIN} auth retry --profile {profile} --org {org}");
    match (block.why, &block.again_at) {
        (_, Some(at)) => format!("a command after {at} sends it once more, and {retry} now"),
        (Why::Refused, None) => format!("with the account's current password, {new}"),
        (Why::Locked, None) => {
            format!("sign in on MyCarePlan's own page first; then {retry}, or with another password, {new}")
        }
        // Two-factor sign-in: while it is on, every try sends another code.
        (Why::NeedsPerson, None) => format!(
            "turn two-factor sign-in off on MyCarePlan's own page first, then {retry}, or with another password, \
             {new}; with it on, read the account on that page"
        ),
        (Why::OutcomeUnknown, None) => format!("{retry} sends it once more; with another password, {new}"),
    }
}

/// An earlier run's try of the stored password stops this one. Nothing is sent.
fn blocked(profile: &ProfileName, org: &str, block: &PasswordBlock) -> CliError {
    CliError::Auth(format!(
        "the password stored for profile `{profile}` at `{org}` was sent on {}, and MyCarePlan {}; it is not sent \
         again {}, since failed sign-ins can lock the account",
        block.at,
        block.why.said(),
        match &block.again_at {
            Some(at) => format!("before {at}"),
            None => "by itself".into(),
        }
    ))
    .because(block.why.reason())
    .with_remedy(way_on(profile, org, block))
}

// ---------------------------------------------------------------- status

/// Whether the profile has an entry at the practice, and the sign-in in it. A key that was not
/// given or is lost is an error: neither says the profile is signed out. A
/// damaged entry is there, with no sign-in to read and a warning on `say`.
fn held_by(
    store: &LoginStore,
    profile: &StoredProfile,
    org_name: &str,
    say: &mut dyn Write,
) -> Result<(bool, Option<Login>), CliError> {
    Ok(match store.held(profile, org_name)? {
        Held::Nothing => (false, None),
        Held::Is(login) => (true, Some(login)),
        Held::Lost(e) if e.reason() == Some(KEY_UNUSABLE) => return Err(e),
        Held::Lost(e) => {
            let name = profile.name();
            let _ = writeln!(
                say,
                "warning: the sign-in stored for profile `{name}` at `{org_name}`: {e}"
            );
            (true, None)
        }
    })
}

/// `password_block` in `auth-status/v1`, as cli-common v0.57.0 prints it.
fn block_json(b: &PasswordBlock) -> serde_json::Value {
    let mut v = json!({ "reason": b.why.reason().slug(), "at": b.at });
    if let Some(at) = &b.again_at {
        v["again_at"] = json!(at);
    }
    v
}

/// `auth status`: local facts only, no request.
pub fn status(stored_profile: &StoredProfile, org_name: &str, json: bool, quiet: bool) -> Result<(), CliError> {
    let profile = stored_profile.name();
    let mut say: Box<dyn Write> = match quiet {
        true => Box::new(std::io::sink()),
        false => Box::new(std::io::stderr()),
    };
    let (stored, login) = held_by(&LoginStore::open()?, stored_profile, org_name, &mut *say)?;
    let now = crate::time::now();
    let token_valid = login
        .as_ref()
        .is_some_and(|l| l.access_token.is_some() && l.expires_at.is_none_or(|t| t > now));
    let record = login.as_ref().and_then(|l| l.guard.record().cloned());
    let stopped = login.as_ref().is_some_and(|l| l.guard.blocked(now).is_some());
    let usable = login.is_some() && (!stopped || token_valid);
    let mut status = AuthStatus::new(true, usable, AuthMethod::Password);
    status.account = Some(format!("{profile}/{org_name}"));
    status.credential_in_keychain = Some(stored);
    let signed_in_at = login.as_ref().and_then(|l| l.signed_in_at.clone());
    let used_at = login.as_ref().and_then(|l| l.used_at.clone());
    let token_expires_at = login.as_ref().and_then(|l| l.expires_at).map(crate::time::rfc3339);
    if json {
        let mut v = status.to_json();
        v["org"] = json!(org_name);
        v["session_valid"] = json!(token_valid);
        v["signed_in_at"] = json!(signed_in_at);
        v["used_at"] = json!(used_at);
        v["token_expires_at"] = json!(token_expires_at);
        // The stored password signs in again without a person, so the
        // sign-in lasts until the password changes: no fixed lifetime.
        v["renews"] = json!(login.is_some() && !stopped);
        if let Some(b) = &record {
            v["password_block"] = block_json(b);
        }
        v["lasts_secs"] = json!(null);
        output::json(&v);
    } else {
        status.render();
        if let Some(at) = &signed_in_at {
            println!("Signed in:     {at}");
        }
        if let Some(at) = &used_at {
            println!("Last read:     {at}");
        }
        if let Some(at) = &token_expires_at {
            println!("Token ends:    {at}");
        }
        if let Some(b) = &record {
            println!("Password:      sent on {}; MyCarePlan {}", b.at, b.why.said());
            println!("               {}", way_on(profile, org_name, b));
        } else if login.is_some() {
            println!("Renewal:       by itself, with the refresh token or the stored password");
        }
    }
    Ok(())
}

// ----------------------------------------------------------------- retry

/// `auth retry`: a person confirmed that the stored password is sent once more,
/// after a try that stopped the runs. Whatever comes of it is on record again.
pub fn retry(
    config: ConfigStore,
    profile: &StoredProfile,
    org_name: &str,
    org: &Org,
    common: &pk_cli_core::CommonArgs,
    force: bool,
) -> Result<(), CliError> {
    let what = "send the stored password once more";
    confirm::require_confirmable(force, common.interactive(), what)?;
    let mut reader = Reader::open(config, profile, org_name, org, common.quiet)?;
    let Some(block) = reader.login.guard.record().cloned() else {
        // `signed_in` says that a sign-in is stored, as `auth status` does. Nobody
        // asked whether its password is right: `sent`.
        if common.json {
            output::json(&json!({ "schema": "auth-retry/v1", "signed_in": true, "sent": false, "org": org_name }));
        } else if !common.quiet {
            eprintln!(
                "nothing to retry: no failed try holds back the password stored for profile `{}` at `{org_name}`",
                profile.name()
            );
        }
        return Ok(());
    };
    let question = format!(
        "The password was sent on {} and MyCarePlan {}. Send it once more? A failed sign-in counts toward the \
         account's lock",
        block.at,
        block.why.said()
    );
    confirm::confirm(force, &question)?;
    reader.renew(Sender::Person(&block))?;
    if common.json {
        output::json(&json!({ "schema": "auth-retry/v1", "signed_in": true, "sent": true, "org": org_name }));
    } else if !common.quiet {
        eprintln!("signed in; commands sign in by themselves again");
    }
    Ok(())
}

// ---------------------------------------------------------------- logout

pub fn logout(profile: &StoredProfile, org_name: &str, json: bool, quiet: bool) -> Result<(), CliError> {
    let store = LoginStore::open()?;
    let removed = !store.lock.forget(|| store.delete(profile, &[org_name]))?.is_empty();
    let profile = profile.name();
    let v = json!({ "schema": "auth-logout/v1", "org": org_name, "session_removed": removed });
    if json {
        output::json(&v);
    } else if !quiet {
        eprintln!(
            "{}",
            if removed {
                format!("removed the sign-in stored for profile `{profile}` at `{org_name}`")
            } else {
                format!("no sign-in was stored for profile `{profile}` at `{org_name}`")
            }
        );
    }
    Ok(())
}

/// `profiles remove`: the profile's sign-in at each practice of the config;
/// `drop_entry` takes the profile out of the config under the lock. A vault key
/// is not needed. What was stored through another `--config`, at a practice
/// this one does not have, is in `profiles leftovers` after.
pub fn remove_login(
    store: &LoginStore,
    gone: &StoredProfile,
    orgs: &[&str],
    drop_entry: DropEntry<'_>,
) -> Result<(), CliError> {
    store.reachable()?;
    store
        .lock
        .forget_then(|| store.delete(gone, orgs), drop_entry)
        .map(drop)
}

/// What `profiles remove` says it did not remove: it clears the practices of
/// this config. `None` when nothing is left.
pub fn left_note(store: &LoginStore, gone: &StoredProfile) -> Option<String> {
    let name = gone.name();
    match store.kept_elsewhere(gone) {
        Some(at) if at.is_empty() => None,
        Some(at) => Some(format!(
            "`{name}` still has a sign-in stored at {}, which this config has no practice for: `{BIN} profiles \
             leftovers --remove {}` removes it",
            at.join(", "),
            gone.storage()
        )),
        None => Some(format!(
            "only `{name}`'s sign-ins at the practices in this config were removed: `{BIN} profiles leftovers` lists \
             any stored through another --config"
        )),
    }
}

/// `profiles leftovers --remove`: refused, with nothing changed, when the
/// vault's key was not given or is lost.
pub fn remove_leftover(store: &LoginStore, left: &Leftover) -> Result<(), CliError> {
    store.read_key()?;
    store.remove_leftover(left)
}

// ----------------------------------------------------------------- reset

/// What `auth reset` asks. One vault serves every `--config`, so it names
/// how many sign-ins no profile of this one has, when the vault can be
/// listed without a keychain dialog; its key is often why one resets it.
fn reset_question(store: &LoginStore, load: impl FnOnce() -> Result<Profiles, CliError>) -> String {
    let quietly = LeftoversArgs {
        no_dialog: true,
        ..Default::default()
    };
    let others = load().and_then(|profiles| {
        let mut found = Leftovers::new(BIN, &profiles)?;
        store.leftovers(&quietly, &mut found)?;
        Ok(found.list().leftovers.iter().map(|l| l.entries).sum::<usize>())
    });
    let others = match others {
        Ok(0) | Err(_) => String::new(),
        Ok(1) => ", 1 of them of no profile in this config".into(),
        Ok(n) => format!(", {n} of them of no profile in this config"),
    };
    format!(
        "Remove every sign-in in {BIN}'s vault{others}, and the vault's key? MyCarePlan is not told. \
         Every --config shares the vault. Each profile signs in again after"
    )
}

/// `auth reset`: every sign-in in the vault and its key, whichever `--config`
/// they are of, removed under the refresh lock and the vault's key lock
/// ([`LoginStore::clear`]). For a key that is lost or damaged, when no
/// sign-in reads; the profiles stay.
/// Destructive, so it asks on a terminal and needs `--force` otherwise
/// (exit 6), decided before the vault is opened.
pub fn reset(
    force: bool,
    interactive: bool,
    json: bool,
    quiet: bool,
    load: impl FnOnce() -> Result<Profiles, CliError>,
) -> Result<(), CliError> {
    let what = "remove every --config's sign-ins and the vault's key";
    pk_cli_core::confirm::require_confirmable(force, interactive, what)?;
    let store = LoginStore::open()?;
    if !force {
        pk_cli_core::confirm::confirm(force, &reset_question(&store, load))?;
    }
    let removed = store.clear()?;
    let v = json!({ "schema": "auth-reset/v1", "removed": removed });
    if json {
        output::json(&v);
    } else if !quiet {
        eprintln!("removed {removed} stored sign-in(s) and the vault's key");
    }
    Ok(())
}

// ---------------------------------------------------------------- reads

/// Reads on one practice's API as one profile.
pub struct Reader {
    store: LoginStore,
    config: ConfigStore,
    profile: StoredProfile,
    org: String,
    login: Login,
    /// The stored sign-in `login` came from.
    seen: Seen,
    write_backs: WriteBacks,
    client: Client,
    quiet: bool,
    /// Whether this run has asked for a token already: one refused after that
    /// is an error, not another sign-in.
    renewed: bool,
    renewal: RunRenewal,
}

/// A run's writes of its sign-in back to the vault. The read each follows went
/// as it went, so a failure is a warning, once per run.
#[derive(Default)]
struct WriteBacks {
    /// `--quiet`: the warning is left out.
    quiet: bool,
    warned: bool,
    /// Another process kept the lock for the whole wait. Waiting again after
    /// every request could hold the run up for minutes, so it writes no more.
    lock_held: bool,
}

impl WriteBacks {
    /// Whether it wrote.
    fn run(&mut self, write: impl FnOnce() -> Result<bool, CliError>) -> bool {
        if self.lock_held {
            return false;
        }
        write().unwrap_or_else(|e| {
            // The kind of a lock that was held, and of a keychain out of reach,
            // which a later write in this run does not get past either.
            self.lock_held = matches!(e.base(), CliError::Upstream(_));
            if !self.warned && !self.quiet {
                eprintln!("warning: the sign-in's changes were not stored: {}", e.message());
                self.warned = true;
            }
            false
        })
    }
}

impl Reader {
    /// `config` says, when a change of the sign-in is kept, whether the profile
    /// is still there.
    pub fn open(
        config: ConfigStore,
        profile: &StoredProfile,
        org_name: &str,
        org: &Org,
        quiet: bool,
    ) -> Result<Reader, CliError> {
        let store = LoginStore::open()?;
        let login = store.load(profile, org_name)?;
        let client = Client::new(&root_of(org)?)?;
        Ok(Reader {
            store,
            config,
            profile: profile.clone(),
            seen: login.seen(),
            write_backs: WriteBacks {
                quiet,
                ..Default::default()
            },
            org: org_name.to_string(),
            login,
            client,
            quiet,
            renewed: false,
            renewal: RunRenewal::default(),
        })
    }

    /// Whether `e` ends an export rather than skips one thing: the sign-in is
    /// refused, or it could not be renewed, and then nothing more can be read.
    pub fn over(&self, e: &CliError) -> bool {
        e.is_auth() || self.renewal.failed()
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// GET `path` (under the API root, or a URL on it). A token that has
    /// ended, or that the API refuses, is renewed once and the read made
    /// again.
    pub fn get(&mut self, path: &str) -> Result<Answer, CliError> {
        self.client.url(path)?;
        if !fresh(&self.login) {
            self.renew(Sender::Run)?;
        }
        let mut answer = self.client.get(path, &self.token())?;
        // Twice: what the first renewal found can be another run's token, which
        // the API may have ended since.
        for _ in 0..2 {
            if answer.status == 401 && !self.renewed {
                self.renew(Sender::Run)?;
                answer = self.client.get(path, &self.token())?;
            }
        }
        if answer.status == 401 {
            return Err(CliError::Auth("the API refused a token it had just granted".into())
                .with_remedy("docs/api.md, \"Traps\""));
        }
        self.save();
        Ok(answer)
    }

    /// Keep the time of the read, and nothing else: the stored tokens can be
    /// another run's, newer than these. Not over another sign-in, and not for a
    /// profile that was removed meanwhile.
    fn save(&mut self) {
        let load = || configured(&self.config);
        self.write_backs.run(|| {
            self.store
                .put_back(load, &self.profile, &self.org, &self.seen, |stored| {
                    stored.used_at = Some(crate::time::now_rfc3339());
                })
        });
    }

    /// GET `path` as JSON, any status but 2xx an error: 404 not found, the
    /// rest upstream.
    pub fn get_json(&mut self, path: &str) -> Result<serde_json::Value, CliError> {
        let a = self.get(path)?;
        match a.status {
            200..=299 => a.json(),
            404 => Err(CliError::NotFound(format!(
                "the API has nothing at {}",
                strip_query(path)
            ))),
            s => Err(CliError::Upstream(format!(
                "the API answered {s} for {}",
                strip_query(path)
            ))),
        }
    }

    /// The access token a read sends.
    fn token(&self) -> Secret {
        dup(self.login.access_token.as_ref().expect("renew leaves a token"))
    }

    /// The web app's OAuth client: the stored one, or the one its script has.
    fn oauth(&self) -> Result<OauthClient, CliError> {
        match (&self.login.client_id, &self.login.client_secret) {
            (Some(id), Some(secret)) => Ok(OauthClient {
                id: dup(id),
                secret: dup(secret),
            }),
            _ => api::discover_client(&web_root()?),
        }
    }

    /// A usable token, under the lock ([`LoginStore::renew`]): the one another
    /// run stored meanwhile, or a new one from the refresh grant, else from the
    /// password grant, unless an earlier try of the password stops this one. With
    /// [`Sender::Person`] the password is sent, whatever the refresh token would
    /// give. A failure is the run's one ([`RunRenewal`]).
    fn renew(&mut self, sender: Sender<'_>) -> Result<(), CliError> {
        let renewal = std::mem::take(&mut self.renewal);
        let done = renewal.renew(|| self.renew_now(sender));
        self.renewal = renewal;
        done
    }

    fn renew_now(&mut self, sender: Sender<'_>) -> Result<(), CliError> {
        if self.renewed {
            return Err(CliError::Auth("the API ended the session twice in one run".into()));
        }
        // Outside the lock: it is another request or two.
        let oauth = self.oauth()?;
        let (client, quiet) = (&self.client, self.quiet);
        let (profile, org) = (self.profile.name(), self.org.as_str());
        let mine = self.login.access_token.as_ref().map(dup);
        let (asked, sent) = (Cell::new(false), Cell::new(false));
        let (login, unstored) = self.store.renew(
            || configured(&self.config),
            &self.profile,
            org,
            &self.login.username,
            |stored| {
                let held = |t: &Option<Secret>| t.as_ref().map(|t| t.expose().to_string());
                match sender {
                    Sender::Run => held(&stored.access_token) == held(&mine) || !fresh(stored),
                    // `send_password` compares what is there with what was confirmed.
                    Sender::Person(_) => true,
                }
            },
            |stored, save| {
                asked.set(true);
                client.within(RENEWAL_LIMIT, || {
                    let refresh = stored.refresh_token.as_ref().map(dup);
                    if let Some(refresh) = refresh.filter(|_| sender == Sender::Run) {
                        if let Some(t) = client.refresh_grant(&oauth, &refresh)? {
                            keep(stored, &oauth, t, false);
                            return Ok(());
                        }
                    }
                    if sender == Sender::Run {
                        // Over for sure: `auth status` must not call it valid.
                        stored.access_token = None;
                    }
                    let t = send_password(
                        stored,
                        |l| &mut l.guard,
                        crate::time::now(),
                        sender,
                        save,
                        |b| blocked(profile, org, b),
                        |l| {
                            sent.set(true);
                            if !quiet {
                                eprintln!("the kept session has ended; signing in again");
                            }
                            client.password_grant(&oauth, &l.username, &l.password)
                        },
                    )
                    .map_err(|e| match stored.guard.record() {
                        // Nothing was sent: the error says itself what to do.
                        _ if !sent.get() => e,
                        // The first run it happened to says what to do too.
                        Some(b) if b.why != Why::OutcomeUnknown || e.remedy().is_none() => {
                            e.with_remedy(way_on(profile, org, b))
                        }
                        // Not about the password: a sign-in also reads the web
                        // app's OAuth client again.
                        None if e.is_auth() && e.remedy().is_none() => e.with_remedy(sign_in_again(profile, org)),
                        _ => e,
                    })?;
                    keep(stored, &oauth, t, true);
                    Ok(())
                })
            },
        )?;
        self.renewed |= asked.get();
        self.seen = login.seen();
        self.login = login;
        match (sender, unstored) {
            (Sender::Run, Some(e)) => drop(self.write_backs.run(|| Err(e))),
            // The record is still there, and stops the next command.
            (Sender::Person(_), Some(e)) => {
                return Err(e.with_note("the password signed in, but that could not be stored, so commands still stop"))
            }
            (_, None) => {}
        }
        Ok(())
    }
}

/// How long a renewal's requests may take together. It holds the lock, which
/// another run waits 75 seconds for.
const RENEWAL_LIMIT: Duration = Duration::from_secs(60);

/// Whether the sign-in's access token is good for another minute.
fn fresh(login: &Login) -> bool {
    login.access_token.is_some() && login.expires_at.is_none_or(|t| t > crate::time::now() + EARLY_SECS)
}

/// `t` in the sign-in.
fn keep(login: &mut Login, oauth: &OauthClient, t: Tokens, with_password: bool) {
    login.client_id = Some(dup(&oauth.id));
    login.client_secret = Some(dup(&oauth.secret));
    login.expires_at = expires_at(&t);
    login.access_token = Some(t.access);
    if t.refresh.is_some() {
        login.refresh_token = t.refresh;
    }
    if with_password {
        login.signed_in_at = Some(crate::time::now_rfc3339());
    }
}

fn strip_query(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

/// `api GET <PATH>`: the answer's body on stdout or to a file, its status
/// and type on stderr.
pub fn api(
    reader: &mut Reader,
    method: &str,
    path: &str,
    output: Option<&std::path::Path>,
    quiet: bool,
) -> Result<(), CliError> {
    if !method.eq_ignore_ascii_case("GET") {
        return Err(CliError::Usage(format!(
            "`{method}`: mycareplan is read-only and sends GET alone"
        )));
    }
    let a = reader.get(path)?;
    if !quiet {
        eprintln!(
            "{} {} ({} bytes)",
            a.status,
            a.content_type.as_deref().unwrap_or("no type"),
            a.body.len()
        );
    }
    match output {
        Some(p) => crate::fsutil::write_private(p, &a.body)?,
        None => {
            use std::io::Write;
            std::io::stdout()
                .write_all(&a.body)
                .map_err(|e| CliError::Other(format!("writing stdout: {e}")))?;
        }
    }
    if a.status >= 400 {
        return Err(CliError::Upstream(format!("the API answered {}", a.status)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_auth::refresh_lock::RefreshLock;
    use pk_cli_auth::vault::{MemoryKeys, Refusal, Vault};
    use pk_cli_config::profile::{ProfileName, StorageName};
    use std::cell::Cell;
    use std::sync::Arc;
    use std::time::Duration;

    /// A vault folder of the test's own, not made yet.
    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mycareplan-auth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// A profile a release from before storage names added.
    fn stored(name: &str) -> StoredProfile {
        let profiles: Profiles = serde_json::from_str(&format!(r#"{{"{name}":{{}}}}"#)).unwrap();
        profiles.stored(&ProfileName::parse(name).unwrap()).unwrap()
    }

    fn dummy() -> Login {
        Login {
            username: Secret::new("dummy-user"),
            password: Secret::new("dummy-password"),
            client_id: None,
            client_secret: None,
            access_token: None,
            refresh_token: None,
            expires_at: None,
            signed_in_at: Some("2026-01-02T03:04:05Z".into()),
            used_at: None,
            guard: Default::default(),
        }
    }

    /// One vault serves every `--config`: the question says so, with how many
    /// sign-ins are of no profile here. Counting them asks the person nothing:
    /// with a keychain that would show a dialog, the number is left out.
    #[test]
    fn a_reset_says_what_it_takes_from_other_configs() {
        let dir = temp_dir("reset");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        for name in ["adult1", "adult2"] {
            open().put(&stored(name), "clinic", &dummy()).unwrap();
        }
        let one = || Ok(serde_json::from_str(r#"{"adult1":{}}"#).unwrap());
        let asked = reset_question(&open(), one);
        assert!(asked.contains("vault, 1 of them of no profile"), "{asked}");
        keys.refuse(Refusal::Denied);
        let reads = keys.reads();
        let asked = reset_question(&open(), one);
        assert!(!asked.contains("of them"), "{asked}");
        assert!(asked.contains("Every --config shares the vault"), "{asked}");
        assert_eq!(keys.reads(), reads, "a dialog");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `auth status` of an entry that does not read: it is there, and not signed
    /// in. Another profile's is not touched by it.
    #[test]
    fn a_damaged_entry_is_stored_and_not_signed_in() {
        let dir = temp_dir("damaged");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        for name in ["adult1", "adult2"] {
            open().put(&stored(name), "clinic", &dummy()).unwrap();
        }
        let vault = Vault::new(keys.clone(), dir.join("vault"));
        vault.put("adult1/clinic", &Secret::new("not-a-sign-in")).unwrap();
        let of = |name: &str| {
            let mut said = Vec::new();
            let held = held_by(&open(), &stored(name), "clinic", &mut said).unwrap();
            (held, String::from_utf8(said).unwrap())
        };
        let (held, said) = of("adult1");
        assert!(matches!(held, (true, None)));
        assert!(
            said.starts_with("warning: the sign-in stored for profile `adult1` at `clinic`: "),
            "{said}"
        );
        assert!(
            said.contains("mycareplan auth logout --profile adult1 --org clinic"),
            "{said}"
        );
        assert!(!said.contains("not-a-sign-in"), "{said}");
        let (held, said) = of("adult2");
        assert!(matches!(held, (true, Some(_))) && said.is_empty());
        assert!(matches!(of("adult3").0, (false, None)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A stored sign-in, also one that does not read, is replaced only with
    /// `--overwrite`, which is said before the password is read.
    #[test]
    fn a_stored_sign_in_is_replaced_with_overwrite_only() {
        use clap::Parser;
        let dir = temp_dir("overwrite");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        let there: Profiles = serde_json::from_str(r#"{"adult1":{}}"#).unwrap();
        let org = crate::orgs::Org {
            api: crate::orgs::Api::default(),
        };
        // A variable that is not set is exit 2 as well, with another message.
        let refused = |words: &[&str]| {
            let base = [
                "mycareplan",
                "auth",
                "login",
                "--org",
                "clinic",
                "--username",
                "u",
                "--from-env",
                "MYCAREPLAN_TEST_NOT_SET",
            ];
            let cli = crate::cli::Cli::try_parse_from(base.iter().chain(words)).unwrap();
            let crate::cli::Command::Auth(crate::cli::AuthCmd::Login(cmd)) = cli.command else {
                panic!("not auth login")
            };
            let load = || Ok(there.clone());
            login_in(&open(), &cmd, &stored("adult1"), "clinic", &org, false, true, load).unwrap_err()
        };
        let vault = Vault::new(keys.clone(), dir.join("vault"));
        for damaged in [false, true] {
            open().put(&stored("adult1"), "clinic", &dummy()).unwrap();
            if damaged {
                vault.put("adult1/clinic", &Secret::new("not-a-sign-in")).unwrap();
            }
            let e = refused(&[]);
            assert_eq!(e.exit_code(), 2, "{e}");
            assert!(e.message().contains("already stored"), "{e}");
            assert!(refused(&["--overwrite"]).message().contains("MYCAREPLAN_TEST_NOT_SET"));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A keychain that does not give the key has lost nothing: a new sign-in
    /// and the removal of a leftover stop before a secret is read, with every
    /// file as it was, also for a profile with none beside another's, and `auth
    /// status` has the error. `auth logout` and `profiles remove` read no key,
    /// and stop only where nothing can be deleted. With the key lost, each names
    /// the way out.
    #[test]
    fn a_keychain_that_does_not_give_the_key_stops_with_nothing_changed() {
        let dir = temp_dir("refused");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        let profiles: Profiles = serde_json::from_str(r#"{"adult1":{},"adult3":{}}"#).unwrap();
        let org = crate::orgs::Org {
            api: crate::orgs::Api::default(),
        };
        // Reaching the password would be exit 2: the variable is not set.
        let cmd = {
            use clap::Parser;
            let words = [
                "mycareplan",
                "auth",
                "login",
                "--org",
                "clinic",
                "--username",
                "u",
                "--from-env",
                "MYCAREPLAN_TEST_NOT_SET",
                "--overwrite",
            ];
            match crate::cli::Cli::try_parse_from(words).unwrap().command {
                crate::cli::Command::Auth(crate::cli::AuthCmd::Login(cmd)) => cmd,
                _ => panic!("not auth login"),
            }
        };
        let sign_in = |who: &str| {
            login_in(&open(), &cmd, &stored(who), "clinic", &org, false, true, || {
                Ok(profiles.clone())
            })
        };
        let status = || held_by(&open(), &stored("adult1"), "clinic", &mut Vec::new()).map(drop);
        let left = Leftover {
            storage_name: StorageName::parse("adult2").unwrap(),
            entries: 1,
            browser_profile: false,
            files: 0,
        };
        let leftover = || remove_leftover(&open(), &left);
        for name in ["adult1", "adult2"] {
            open().put(&stored(name), "clinic", &dummy()).unwrap();
        }
        let files = || {
            let all = std::fs::read_dir(dir.join("vault")).unwrap();
            let mut all: Vec<_> = all.map(|f| f.unwrap().path()).collect();
            all.sort();
            let read = |f: std::path::PathBuf| (f.clone(), std::fs::read(f).unwrap());
            all.into_iter().map(read).collect::<Vec<_>>()
        };
        let before = files();
        let dropped = Cell::new(0);
        let remove = || {
            let drop_entry = || {
                dropped.set(dropped.get() + 1);
                Ok(())
            };
            remove_login(&open(), &stored("adult1"), &["clinic"], &drop_entry)
        };
        let refusals = Refusal::ALL.map(Some).into_iter().chain([None]);
        for (how, code) in refusals.zip([1, 3, 3, 5]) {
            match how {
                Some(how) => keys.refuse(how),
                None => keys.cut_off(),
            }
            for r in [sign_in("adult1"), sign_in("adult3"), status(), leftover()] {
                let e = r.unwrap_err();
                assert!(e.key_not_given(), "{how:?}: {e}");
                assert_eq!((e.exit_code(), files()), (code, before.clone()), "{how:?}: {e}");
            }
            if how.is_none() {
                assert_eq!(remove().unwrap_err().exit_code(), 5);
                assert_eq!((files(), dropped.get()), (before.clone(), 0));
            }
            keys.reconnect();
        }
        assert_eq!(sign_in("adult1").unwrap_err().exit_code(), 2);
        keys.forget();
        for r in [sign_in("adult1"), sign_in("adult3"), status(), leftover()] {
            let e = r.unwrap_err();
            assert!(e.remedy().unwrap().starts_with("mycareplan auth reset"), "{e}");
            assert_eq!(files(), before);
        }
        let reads = keys.reads();
        remove().unwrap();
        assert_eq!((files().len(), dropped.get()), (before.len() - 1, 1));
        assert_eq!(keys.reads(), reads, "a dialog");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A sign-in at a practice this config does not have stays after a removal,
    /// which says so without a dialog: by name when the key is at hand, and that
    /// it did not look when it is not.
    #[test]
    fn a_removal_says_what_it_left_at_another_configs_practice() {
        let dir = temp_dir("elsewhere");
        let keys = Arc::new(MemoryKeys::new());
        let open = || LoginStore::with_vault(Vault::new(keys.clone(), dir.join("vault")));
        let (adult1, adult2) = (stored("adult1"), stored("adult2"));
        for (who, org) in [(&adult1, "clinic"), (&adult1, "other"), (&adult2, "clinic")] {
            open().put(who, org, &dummy()).unwrap();
        }
        remove_login(&open(), &adult1, &["clinic"], &|| Ok(())).unwrap();
        let said = left_note(&open(), &adult1).unwrap();
        assert!(said.contains("at other, "), "{said}");
        assert!(said.contains("profiles leftovers --remove adult1`"), "{said}");
        let reads = keys.reads();
        keys.refuse(Refusal::Denied);
        let said = left_note(&open(), &adult1).unwrap();
        assert!(said.contains("lists any stored through"), "{said}");
        assert_eq!(keys.reads(), reads, "a dialog");
        keys.reconnect();
        remove_login(&open(), &adult2, &["clinic"], &|| Ok(())).unwrap();
        assert_eq!(left_note(&open(), &adult2), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A lock another process keeps is waited for once in a run. Any other
    /// failure is over at once, so the next change is tried again.
    #[test]
    fn a_lock_that_is_held_is_waited_for_once_in_a_run() {
        let lock = RefreshLock::for_test().wait_at_most(Duration::from_millis(50));
        let tried = Cell::new(0);
        let mut runs = WriteBacks::default();
        let mut write = |answer: fn() -> Result<bool, CliError>| {
            let wrote = runs.run(|| {
                tried.set(tried.get() + 1);
                lock.hold(answer)
            });
            (tried.get(), wrote, runs.warned)
        };
        assert_eq!(write(|| Ok(true)), (1, true, false));
        let unread = || Err(CliError::Other("the config does not read".into()));
        assert_eq!(write(unread), (2, false, true));
        let held = RefreshLock::at(lock.path()).hold(|| Ok([write(|| Ok(true)), write(|| Ok(true))]));
        assert_eq!(held.unwrap(), [(3, false, true); 2]);
        assert_eq!(write(|| Ok(true)), (3, false, true));
    }
}
