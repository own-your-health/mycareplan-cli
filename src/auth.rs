//! `auth login`, `auth status`, `auth logout` and `auth reset`, what
//! `profiles remove` removes, and [`Reader`]: reads on the API that renew
//! the access token by themselves, with the refresh token or, when that is
//! refused, the stored password.
//!
//! A sign-in is kept through [`LoginStore`], which alone knows where.

use pk_cli_auth::{AuthLogin, AuthMethod, AuthStatus};
use pk_cli_config::profile::ProfileName;
use pk_cli_core::{output, CliError, Reason};
use pk_cli_secrets::{OnePassword, Secret};
use serde_json::json;

use crate::api::{self, dup, Answer, Client, Granted, OauthClient, Tokens};
use crate::cli::{LoginCmd, BIN};
use crate::orgs::Org;
use crate::session::{self, Login, LoginStore};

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

/// Sign in with the password grant: the tokens, or exit 3 when the account
/// asks for a second factor.
fn password_sign_in(
    client: &Client,
    oauth: &OauthClient,
    username: &Secret,
    password: &Secret,
) -> Result<Tokens, CliError> {
    match client.password_grant(oauth, username, password)? {
        Granted::Tokens(t) => Ok(t),
        Granted::SecondFactor => Err(CliError::Auth(
            "the account has two-factor sign-in on, which this mycareplan does not support yet".into(),
        )
        .because(Reason::Provider("second_factor"))
        .with_remedy("docs/api.md, \"Two-factor sign-in\"")),
    }
}

// ----------------------------------------------------------------- login

pub fn login(
    cmd: &LoginCmd,
    profile: &ProfileName,
    org_name: &str,
    org: &Org,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    let op = OnePassword::new();
    // The secrets first, so a bad flag reaches neither the vault nor the API.
    let username = match (&cmd.username, &cmd.username_op) {
        (Some(u), None) if !u.trim().is_empty() => Secret::new(u.trim().to_string()),
        (None, Some(reference)) => op.read(reference)?,
        _ => {
            return Err(CliError::Usage(
                "pass --username <NAME> or --username-op <REFERENCE>".into(),
            ))
        }
    };
    if username.is_empty() {
        return Err(CliError::Usage("the user name is empty".into()));
    }
    let password = cmd.password.read_with_op(&cmd.op, &op, Some("MyCarePlan password"))?;
    if password.is_empty() {
        return Err(CliError::Usage("the password is empty".into()));
    }
    let store = LoginStore::open()?;
    if !cmd.overwrite {
        let stored = match store.get(profile, org_name) {
            Ok(found) => found.is_some(),
            Err(e) if e.reason() == Some(Reason::CredentialUnreadable) => true,
            Err(e) => return Err(e),
        };
        if stored {
            return Err(CliError::Usage(format!(
                "a sign-in is already stored for profile `{profile}` at `{org_name}`; pass --overwrite to replace it \
                 (`{BIN} auth logout --profile {profile} --org {org_name}` removes it)"
            )));
        }
    }
    let oauth = api::discover_client(&web_root()?)?;
    let client = Client::new(&root_of(org)?)?;
    let tokens = password_sign_in(&client, &oauth, &username, &password)?;
    let now = crate::time::now_rfc3339();
    store.put(
        profile,
        org_name,
        &Login {
            username,
            password,
            client_id: Some(oauth.id),
            client_secret: Some(oauth.secret),
            expires_at: expires_at(&tokens),
            access_token: Some(tokens.access),
            refresh_token: tokens.refresh,
            signed_in_at: Some(now.clone()),
            used_at: Some(now),
        },
    )?;
    if !quiet {
        eprintln!("signed in; the sign-in is stored for profile `{profile}` at `{org_name}`");
    }
    if json {
        output::json(&AuthLogin::stored(true).to_json());
    }
    Ok(())
}

// ---------------------------------------------------------------- status

/// `auth status`: local facts only, no request.
pub fn status(profile: &ProfileName, org_name: &str, json: bool, quiet: bool) -> Result<(), CliError> {
    let store = LoginStore::open()?;
    let (stored, login) = match store.get(profile, org_name) {
        Ok(l) => (l.is_some(), l),
        Err(e) if e.reason() == Some(Reason::CredentialUnreadable) => {
            if !quiet {
                eprintln!("warning: {}", e.message());
            }
            (true, None)
        }
        Err(e) => return Err(e),
    };
    let now = crate::time::now();
    let token_valid = login
        .as_ref()
        .is_some_and(|l| l.access_token.is_some() && l.expires_at.is_none_or(|t| t > now));
    let mut status = AuthStatus::new(true, login.is_some(), AuthMethod::Password);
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
        v["renews"] = json!(login.is_some());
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
        if login.is_some() {
            println!("Renewal:       by itself, with the refresh token or the stored password");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- logout

pub fn logout(profile: &ProfileName, org_name: &str, json: bool, quiet: bool) -> Result<(), CliError> {
    let removed = LoginStore::open()?.delete(profile, org_name)?;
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

/// Every sign-in stored for a profile, removed (`profiles remove`). Which
/// practices had one.
pub fn forget_profile(profile: &ProfileName) -> Result<Vec<String>, CliError> {
    let store = LoginStore::open()?;
    let orgs = store.orgs_of(profile)?;
    for o in &orgs {
        store.delete(profile, o)?;
    }
    Ok(orgs)
}

// ----------------------------------------------------------------- reset

pub fn reset(force: bool, interactive: bool, json: bool, quiet: bool) -> Result<(), CliError> {
    pk_cli_core::confirm::require_confirmable(force, interactive, "remove every stored sign-in")?;
    pk_cli_core::confirm::confirm(
        force,
        "Remove every stored sign-in and the vault's key from the keychain?",
    )?;
    let removed = LoginStore::open()?.clear()?;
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
    profile: ProfileName,
    org: String,
    login: Login,
    client: Client,
    quiet: bool,
    /// Whether this run has renewed already: a token refused twice in one
    /// run is an error, not another sign-in.
    renewed: bool,
}

impl Reader {
    pub fn open(profile: &ProfileName, org_name: &str, org: &Org, quiet: bool) -> Result<Reader, CliError> {
        let store = LoginStore::open()?;
        let login = store.load(profile, org_name)?;
        let client = Client::new(&root_of(org)?)?;
        Ok(Reader {
            store,
            profile: profile.clone(),
            org: org_name.to_string(),
            login,
            client,
            quiet,
            renewed: false,
        })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    fn fresh(&self) -> bool {
        self.login.access_token.is_some()
            && self
                .login
                .expires_at
                .is_none_or(|t| t > crate::time::now() + EARLY_SECS)
    }

    /// GET `path` (under the API root, or a URL on it). A token that has
    /// ended, or that the API refuses, is renewed once and the read made
    /// again.
    pub fn get(&mut self, path: &str) -> Result<Answer, CliError> {
        self.client.url(path)?;
        if !self.fresh() {
            self.renew()?;
        }
        let token = dup(self.login.access_token.as_ref().expect("renew leaves a token"));
        let mut answer = self.client.get(path, &token)?;
        if answer.status == 401 && !self.renewed {
            self.renew()?;
            let token = dup(self.login.access_token.as_ref().expect("renew leaves a token"));
            answer = self.client.get(path, &token)?;
        }
        if answer.status == 401 {
            return Err(CliError::Auth("the API refused a token it had just granted".into())
                .with_remedy("docs/api.md, \"Traps\""));
        }
        self.login.used_at = Some(crate::time::now_rfc3339());
        self.store.put(&self.profile, &self.org, &self.login)?;
        Ok(answer)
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

    fn oauth(&mut self) -> Result<OauthClient, CliError> {
        if let (Some(id), Some(secret)) = (&self.login.client_id, &self.login.client_secret) {
            return Ok(OauthClient {
                id: dup(id),
                secret: dup(secret),
            });
        }
        let c = api::discover_client(&web_root()?)?;
        self.login.client_id = Some(dup(&c.id));
        self.login.client_secret = Some(dup(&c.secret));
        Ok(c)
    }

    /// A new access token: the refresh grant, else the password grant.
    fn renew(&mut self) -> Result<(), CliError> {
        if self.renewed {
            return Err(CliError::Auth("the API ended the session twice in one run".into()));
        }
        self.renewed = true;
        let oauth = self.oauth()?;
        if let Some(refresh) = self.login.refresh_token.as_ref().map(dup) {
            if let Some(t) = self.client.refresh_grant(&oauth, &refresh)? {
                self.keep(t, false);
                return Ok(());
            }
        }
        if !self.quiet {
            eprintln!("the kept session has ended; signing in again");
        }
        let t = password_sign_in(&self.client, &oauth, &self.login.username, &self.login.password).map_err(|e| {
            if e.is_auth() {
                e.with_remedy(format!(
                    "{BIN} auth login --profile {} --org {} --overwrite with the account's current password",
                    self.profile, self.org
                ))
            } else {
                e
            }
        })?;
        self.keep(t, true);
        Ok(())
    }

    fn keep(&mut self, t: Tokens, with_password: bool) {
        self.login.expires_at = expires_at(&t);
        self.login.access_token = Some(t.access);
        if t.refresh.is_some() {
            self.login.refresh_token = t.refresh;
        }
        if with_password {
            self.login.signed_in_at = Some(crate::time::now_rfc3339());
        }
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
