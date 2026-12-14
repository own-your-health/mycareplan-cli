//! MyCarePlan's API as its own web app talks to it (docs/api.md has every
//! request and the traps):
//!
//! - the web app's OAuth client: an id and secret in its public script,
//!   read at sign-in ([`discover_client`]) rather than kept in this code;
//! - `POST /oauth/v2/token`: the password grant and the refresh grant, both
//!   under HTTP Basic with that client;
//! - reads under `/api/` with the access token as a bearer.
//!
//! Every request goes to the configured API's host, under its root: a URL
//! anywhere else is refused before it is sent, so neither the password nor
//! a token leaves it. No redirect is followed.

use std::cell::Cell;
use std::time::{Duration, Instant};

use base64::Engine;
use pk_cli_core::CliError;
use pk_cli_secrets::Secret;
use reqwest::blocking::Client as Http;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde_json::Value;

use pk_cli_auth::password_guard::{Unsigned, Why};

/// What every request says it is.
pub const USER_AGENT: &str = concat!(
    "mycareplan/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/own-your-health/mycareplan-cli)"
);

/// The longest body read into memory: a document's file.
pub const MAX_BODY: u64 = 64 * 1024 * 1024;

/// The token endpoint under the API root, for both grants.
pub const TOKEN_PATH: &str = "/oauth/v2/token";

/// The web app, whose page names its script, whose script holds the OAuth
/// client.
pub const WEB_APP: &str = "https://web.my-care-plan.com";

/// One answer from the API.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body as JSON; an answer that is not JSON is the API changing
    /// under us, not an empty result.
    pub fn json(&self) -> Result<Value, CliError> {
        serde_json::from_slice(&self.body).map_err(|_| {
            CliError::Upstream(format!(
                "the API answered {} with something other than JSON ({})",
                self.status,
                self.content_type.as_deref().unwrap_or("no type")
            ))
            .with_remedy("docs/api.md, \"Traps\"")
        })
    }
}

/// The web app's OAuth client.
pub struct OauthClient {
    pub id: Secret,
    pub secret: Secret,
}

/// A copy of a secret, for a value that is kept and also sent.
pub fn dup(s: &Secret) -> Secret {
    Secret::new(s.expose().to_string())
}

/// The tokens a grant answers.
pub struct Tokens {
    pub access: Secret,
    pub refresh: Option<Secret>,
    /// Seconds the access token lasts, as the answer says.
    pub expires_in: Option<u64>,
}

/// A client of one API root.
pub struct Client {
    root: String,
    http: Http,
    /// When every request has to be over, inside [`Client::within`].
    until: Cell<Option<Instant>>,
}

impl Client {
    /// A client of the API at `root` (`https://api.my-care-plan.com`, or a
    /// test server on this machine).
    pub fn new(root: &str) -> Result<Client, CliError> {
        let http = Http::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| CliError::Other(format!("building the HTTP client: {e}")))?;
        Ok(Client {
            root: root.trim_end_matches('/').to_string(),
            http,
            until: Cell::new(None),
        })
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    /// The URL of `path` under the root (leading /), or `path` itself when
    /// it is a URL under the root.
    pub fn url(&self, path: &str) -> Result<String, CliError> {
        let url = if path.starts_with("https://") || path.starts_with("http://") {
            path.to_string()
        } else if path.starts_with('/') {
            format!("{}{}", self.root, path)
        } else {
            return Err(CliError::Usage(format!(
                "`{path}` is not a path under the API (it needs a leading /)"
            )));
        };
        if !self.owns(&url) {
            return Err(CliError::Usage(format!(
                "`{url}` is not on the API ({}); mycareplan sends nothing anywhere else",
                self.root
            )));
        }
        Ok(url)
    }

    /// Whether `url` is under the root, on its scheme, host and port.
    pub fn owns(&self, url: &str) -> bool {
        let (Ok(u), Ok(r)) = (url::Url::parse(url), url::Url::parse(&self.root)) else {
            return false;
        };
        u.scheme() == r.scheme()
            && u.host_str() == r.host_str()
            && u.port_or_known_default() == r.port_or_known_default()
            && (r.path() == "/"
                || u.path() == r.path()
                || u.path().starts_with(&format!("{}/", r.path().trim_end_matches('/'))))
    }

    /// Run `requests` with one time limit for all of them. A renewal holds the
    /// lock, and has to be done before another run gives up waiting for it.
    pub fn within<T>(&self, limit: Duration, requests: impl FnOnce() -> T) -> T {
        self.until.set(Some(Instant::now() + limit));
        let done = requests();
        self.until.set(None);
        done
    }

    fn send(&self, req: reqwest::blocking::RequestBuilder) -> Result<Answer, CliError> {
        self.try_send(req).map_err(|(_, e)| e)
    }

    /// [`send`](Self::send), and whether the request can have reached the API.
    fn try_send(&self, req: reqwest::blocking::RequestBuilder) -> Result<Answer, (bool, CliError)> {
        let req = match self.until.get() {
            None => req,
            Some(until) => {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err((
                        false,
                        CliError::Upstream("the API took too long to renew the sign-in".into()),
                    ));
                }
                req.timeout(left)
            }
        };
        let resp = req.send().map_err(|e| {
            let sent = !(e.is_connect() || e.is_builder());
            (
                sent,
                CliError::Upstream(format!("could not reach the API: {}", e.without_url())),
            )
        })?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if resp.content_length().is_some_and(|n| n > MAX_BODY) {
            return Err((
                true,
                CliError::Upstream(format!("the API's answer is over {MAX_BODY} bytes")),
            ));
        }
        let mut body = Vec::new();
        use std::io::Read;
        resp.take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(|e| (true, CliError::Upstream(format!("reading the API's answer: {e}"))))?;
        if body.len() as u64 > MAX_BODY {
            return Err((
                true,
                CliError::Upstream(format!("the API's answer is over {MAX_BODY} bytes")),
            ));
        }
        Ok(Answer {
            status,
            content_type,
            body,
        })
    }

    /// GET `path` with the access token.
    pub fn get(&self, path: &str, access: &Secret) -> Result<Answer, CliError> {
        let url = self.url(path)?;
        self.send(
            self.http
                .get(url)
                .header(AUTHORIZATION, format!("Bearer {}", access.expose()))
                .header("Accept", "application/json"),
        )
    }

    fn token(&self, client: &OauthClient, form: &[(&str, &str)]) -> Result<Answer, (bool, CliError)> {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            client.id.expose(),
            client.secret.expose()
        ));
        let body = form
            .iter()
            .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        self.try_send(
            self.http
                .post(self.url(TOKEN_PATH).map_err(|e| (false, e))?)
                .header(AUTHORIZATION, format!("Basic {basic}"))
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .body(body),
        )
    }

    /// The password grant, as the web app's sign-in sends it. A failure says what
    /// it means for a stored password (docs/api.md, "Signing in").
    pub fn password_grant(
        &self,
        client: &OauthClient,
        username: &Secret,
        password: &Secret,
    ) -> Result<Tokens, Unsigned> {
        let unknown = |e| Unsigned::because(Why::OutcomeUnknown, e);
        let a = self
            .token(
                client,
                &[
                    ("username", username.expose()),
                    ("password", password.expose()),
                    ("grant_type", "password"),
                ],
            )
            .map_err(|(sent, e)| if sent { unknown(e) } else { Unsigned::untried(e) })?;
        match a.status {
            200 => {
                let v = a.json().map_err(unknown)?;
                let text = |k: &str| v.get(k).and_then(Value::as_str).is_some();
                if !text("access_token") && text("auth_code") {
                    let e = CliError::Auth(
                        "the account has two-factor sign-in on, which this mycareplan does not support yet".into(),
                    )
                    .because(Why::NeedsPerson.reason())
                    .with_remedy(
                        "read this account on MyCarePlan's own page, or turn two-factor sign-in off there and run \
                         `mycareplan auth login --overwrite` with the profile and practice",
                    );
                    return Err(Unsigned::because(Why::NeedsPerson, e));
                }
                tokens(&v).map_err(unknown)
            }
            400 | 401 => {
                let code = oauth_error(&a);
                let said = code.as_deref().map(|c| format!(" ({c})")).unwrap_or_default();
                // Of OAuth's errors (RFC 6749, 5.2) this one is about the password.
                Err(match code.as_deref() {
                    Some("invalid_grant") => Unsigned::because(
                        Why::Refused,
                        CliError::Auth(format!("MyCarePlan refused the user name and password{said}"))
                            .because(Why::Refused.reason())
                            .with_remedy(
                                "check them on MyCarePlan's own page before trying again: repeated failures can lock the \
                                 account",
                            ),
                    ),
                    Some(
                        "invalid_client"
                        | "invalid_request"
                        | "invalid_scope"
                        | "unauthorized_client"
                        | "unsupported_grant_type",
                    ) => Unsigned::untried(CliError::Auth(format!("MyCarePlan refused the sign-in{said}"))),
                    _ => unknown(CliError::Auth(format!("MyCarePlan refused the sign-in{said}"))),
                })
            }
            s => {
                let e = CliError::Upstream(format!("the token endpoint answered {s}"));
                // A rate limit or a server error judged nothing. Any other may have.
                Err(if s == 429 || s >= 500 {
                    Unsigned::untried(e)
                } else {
                    unknown(e)
                })
            }
        }
    }

    /// The refresh grant. `Ok(None)` when the refresh token is refused, so
    /// the caller signs in again with the password.
    pub fn refresh_grant(&self, client: &OauthClient, refresh: &Secret) -> Result<Option<Tokens>, CliError> {
        let a = self
            .token(
                client,
                &[("grant_type", "refresh_token"), ("refresh_token", refresh.expose())],
            )
            .map_err(|(_, e)| e)?;
        match a.status {
            200 => Ok(Some(tokens(&a.json()?)?)),
            400 | 401 => Ok(None),
            s => Err(CliError::Upstream(format!("the token endpoint answered {s}"))),
        }
    }
}

fn tokens(v: &Value) -> Result<Tokens, CliError> {
    let access = v
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::Upstream("the token endpoint's answer has no access_token".into()))?;
    Ok(Tokens {
        access: Secret::new(access.to_string()),
        refresh: v
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| Secret::new(s.to_string())),
        expires_in: v.get("expires_in").and_then(Value::as_u64),
    })
}

/// The OAuth error code of a refused grant (`invalid_grant`), never its
/// description, which may repeat what was sent.
fn oauth_error(a: &Answer) -> Option<String> {
    let v: Value = serde_json::from_slice(&a.body).ok()?;
    let e = v.get("error")?.as_str()?;
    e.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        .then(|| e.to_string())
}

pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// --------------------------------------------------- the web app's client

/// The web app's OAuth client, read from its public script: the page names
/// `main.<hash>.js`, whose production settings hold `clientId` and
/// `clientSecret` beside `serverUrl`. `web` is the web app's root.
pub fn discover_client(web: &str) -> Result<OauthClient, CliError> {
    let http = Http::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| CliError::Other(format!("building the HTTP client: {e}")))?;
    let fetch = |url: &str| -> Result<String, CliError> {
        let r = http
            .get(url)
            .send()
            .map_err(|e| CliError::Upstream(format!("could not reach the web app: {}", e.without_url())))?;
        if !r.status().is_success() {
            return Err(CliError::Upstream(format!(
                "the web app answered {}",
                r.status().as_u16()
            )));
        }
        r.text()
            .map_err(|e| CliError::Upstream(format!("reading the web app: {e}")))
    };
    let web = web.trim_end_matches('/');
    let page = fetch(&format!("{web}/login"))?;
    let script = main_script(&page).ok_or_else(|| {
        CliError::Upstream("the web app's page names no main script".into())
            .with_remedy("docs/api.md, \"The OAuth client\"")
    })?;
    let js = fetch(&format!("{web}/{script}"))?;
    client_in_script(&js).ok_or_else(|| {
        CliError::Upstream("the web app's script holds no OAuth client".into())
            .with_remedy("docs/api.md, \"The OAuth client\"")
    })
}

/// The `main.<hash>.js` a page's `<script src>` names.
pub fn main_script(html: &str) -> Option<String> {
    html.split("src=\"").skip(1).find_map(|rest| {
        let src = rest.split('"').next()?;
        let name = src.trim_start_matches('/');
        (name.starts_with("main.") && name.ends_with(".js") && !name.contains('/') && !name.contains(".."))
            .then(|| name.to_string())
    })
}

/// `clientId` and `clientSecret` from the settings that name the production
/// `serverUrl`. The script holds other environments' settings too; only the
/// block naming `api.my-care-plan.com` is read.
pub fn client_in_script(js: &str) -> Option<OauthClient> {
    let at = js.find("serverUrl:\"https://api.my-care-plan.com\"")?;
    let block = &js[at..js.len().min(at + 600)];
    let value = |key: &str| -> Option<String> {
        let start = block.find(&format!("{key}:\""))? + key.len() + 2;
        let v = block[start..].split('"').next()?;
        (!v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')).then(|| v.to_string())
    };
    Some(OauthClient {
        id: Secret::new(value("clientId")?),
        secret: Secret::new(value("clientSecret")?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Being offline judges no password: a connection that did not open sent
    /// nothing, and one that closed without an answer may have.
    #[test]
    fn a_request_is_sent_only_over_a_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let client = Client::new(&root).unwrap();
        let post = || client.try_send(client.http.post(&root).body("{}"));
        let server = std::thread::spawn(move || drop(listener.accept().unwrap()));
        assert!(post().err().unwrap().0);
        server.join().unwrap();
        // The listener went with the thread.
        assert!(!post().err().unwrap().0);
    }

    #[test]
    fn the_main_script_is_the_one_the_page_names() {
        let html =
            r#"<script src="runtime.1.js" type="module"></script><script src="main.abc123.js" type="module"></script>"#;
        assert_eq!(main_script(html).as_deref(), Some("main.abc123.js"));
        assert_eq!(main_script(r#"<script src="https://x/main.1.js">"#), None);
        assert_eq!(main_script("<html></html>"), None);
    }

    #[test]
    fn the_client_is_read_from_the_production_block_only() {
        let js = r#"a={serverUrl:"https://api.example.test",clientId:"wrong_1",clientSecret:"wrong2"},b={name:p.PROD,serverUrl:"https://api.my-care-plan.com",clientId:"1_abcDEF",clientSecret:"s3cr3t",googleMapsApiKey:"k"}"#;
        let c = client_in_script(js).unwrap();
        assert_eq!(c.id.expose(), "1_abcDEF");
        assert_eq!(c.secret.expose(), "s3cr3t");
        assert!(client_in_script(r#"serverUrl:"https://api.my-care-plan.com",clientId:"",clientSecret:"x""#).is_none());
        assert!(client_in_script("nothing here").is_none());
    }

    #[test]
    fn only_urls_under_the_root_are_sent_to() {
        let c = Client::new("https://api.my-care-plan.com").unwrap();
        assert_eq!(
            c.url("/api/user/account").unwrap(),
            "https://api.my-care-plan.com/api/user/account"
        );
        assert!(c.url("https://api.my-care-plan.com/api/x").is_ok());
        assert!(c.url("https://elsewhere.example/api/x").is_err());
        assert!(c.url("http://api.my-care-plan.com/api/x").is_err());
        assert!(c.url("api/x").is_err());
    }

    #[test]
    fn form_values_are_encoded() {
        assert_eq!(form_encode("a b&c=d/é"), "a+b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn an_oauth_error_is_its_code_alone() {
        let a = Answer {
            status: 400,
            content_type: None,
            body: br#"{"error":"invalid_grant","error_description":"Invalid username and password combination"}"#
                .to_vec(),
        };
        assert_eq!(oauth_error(&a).as_deref(), Some("invalid_grant"));
        let odd = Answer {
            status: 400,
            content_type: None,
            body: br#"{"error":"user x@y not found"}"#.to_vec(),
        };
        assert_eq!(oauth_error(&odd), None);
    }
}
