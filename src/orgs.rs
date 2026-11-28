//! The practices: each one a MyCarePlan service a patient signs in to, kept
//! in the config under a name of the user's own. A practice is local
//! configuration; no practice is named in this code.
//!
//! Qure4u serves MyCarePlan, and the apps practices brand from it, from one
//! web app (`https://web.my-care-plan.com`) over one API
//! (`https://api.my-care-plan.com`): the sign-in page asks for no practice
//! (docs/api.md, "The service"). A practice's entry is that API's address,
//! so the account's records are filed under the practice that holds them.

use std::collections::BTreeMap;

use pk_cli_core::CliError;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::cli::BIN;

/// The domains MyCarePlan is served from. An API address on any other host
/// is refused before anything is sent to it, so the stored password only
/// ever goes to Qure4u.
pub const SERVICE_DOMAINS: &[&str] = &["my-care-plan.com"];

/// The API every MyCarePlan app the practice's website links to talks to.
pub const DEFAULT_API: &str = "https://api.my-care-plan.com";

/// The web app's sign-in page, which a person can open in a browser.
pub const WEB_LOGIN: &str = "https://web.my-care-plan.com/login";

/// An API root, `https://<host>[/<path>]`, with no trailing slash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Api(String);

impl Api {
    /// An API address: https only, on a MyCarePlan host, with no user,
    /// password, port, query or fragment.
    pub fn parse(address: &str) -> Result<Api, CliError> {
        let bad = |why: &str| {
            CliError::Usage(format!("`{address}` is not a MyCarePlan API address: {why}"))
                .with_remedy(format!("leave --api out for {DEFAULT_API}"))
        };
        let url = Url::parse(address.trim()).map_err(|_| bad("not a URL"))?;
        if url.scheme() != "https" {
            return Err(bad("it must be https"));
        }
        if !url.username().is_empty() || url.password().is_some() || url.port().is_some() {
            return Err(bad("it carries a user, password or port"));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(bad("it carries a query or fragment"));
        }
        let host = url
            .host_str()
            .ok_or_else(|| bad("it has no host"))?
            .to_ascii_lowercase();
        if !is_service_host(&host) {
            return Err(bad(&format!("its host is not under {}", SERVICE_DOMAINS.join(" or "))));
        }
        let path = url.path().trim_end_matches('/');
        Ok(Api(format!("https://{host}{path}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for Api {
    fn default() -> Api {
        Api(DEFAULT_API.to_string())
    }
}

/// Whether `host` is one MyCarePlan is served from: one of
/// [`SERVICE_DOMAINS`] or a name under one.
pub fn is_service_host(host: &str) -> bool {
    SERVICE_DOMAINS
        .iter()
        .any(|d| host == *d || host.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
}

/// One configured practice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Org {
    /// The API its app talks to.
    #[serde(default)]
    pub api: Api,
}

/// The configured practices, by name.
pub type Orgs = BTreeMap<String, Org>;

/// A practice name: 1 to 32 lowercase letters, digits, `-` or `_`, starting
/// with a letter or a digit; the same rule as a profile's.
pub fn parse_name(name: &str) -> Result<String, CliError> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(name.to_string())
    } else {
        Err(CliError::Usage(format!(
            "`{name}` is not a practice name: 1 to 32 lowercase letters, digits, `-` or `_`, starting with a letter \
             or a digit"
        )))
    }
}

/// The practice a command reads: `--org` (or `MYCAREPLAN_ORG`), which must
/// be configured. Never picked when not given, even when one is configured.
pub fn resolve<'a>(given: Option<&str>, orgs: &'a Orgs) -> Result<(String, &'a Org), CliError> {
    let names = || orgs.keys().cloned().collect::<Vec<_>>().join(", ");
    let Some(name) = given.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(if orgs.is_empty() {
            CliError::Usage("no practice is configured".into()).with_remedy(format!("{BIN} orgs add <NAME>"))
        } else {
            CliError::Usage(format!("--org <NAME> is required; configured: {}", names()))
        });
    };
    match orgs.get(name) {
        Some(org) => Ok((name.to_string(), org)),
        None if orgs.is_empty() => Err(CliError::Usage(format!("no practice `{name}`: none is configured"))
            .with_remedy(format!("{BIN} orgs add {name}"))),
        None => Err(CliError::Usage(format!(
            "no practice `{name}`; configured: {}",
            names()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_on_the_service_is_an_api() {
        assert_eq!(
            Api::parse("https://api.my-care-plan.com/").unwrap().as_str(),
            DEFAULT_API
        );
        assert_eq!(
            Api::parse("https://API.my-care-plan.com/v2/").unwrap().as_str(),
            "https://api.my-care-plan.com/v2"
        );
        for bad in [
            "http://api.my-care-plan.com",
            "https://api.my-care-plan.com.example.org",
            "https://evil-my-care-plan.com",
            "https://api.my-care-plan.com:8443",
            "https://api.my-care-plan.com/?x=1",
            "not a url",
        ] {
            assert!(Api::parse(bad).is_err(), "{bad}");
        }
        // A user and password in the address, built here so no address-like
        // text is in the source.
        let with_user = format!("https://user:pass{}api.my-care-plan.com", '@');
        assert!(Api::parse(&with_user).is_err());
    }

    #[test]
    fn a_practice_is_named_never_picked() {
        let mut orgs = Orgs::new();
        assert_eq!(resolve(None, &orgs).unwrap_err().exit_code(), 2);
        orgs.insert("clinic".into(), Org { api: Api::default() });
        assert_eq!(resolve(None, &orgs).unwrap_err().exit_code(), 2);
        assert_eq!(resolve(Some("clinic"), &orgs).unwrap().0, "clinic");
        assert_eq!(resolve(Some("other"), &orgs).unwrap_err().exit_code(), 2);
        assert!(parse_name("Clinic").is_err());
        assert!(parse_name("-x").is_err());
        assert!(parse_name("a_b-1").is_ok());
    }
}
