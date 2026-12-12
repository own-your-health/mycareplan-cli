//! The command dispatch, and the commands that read no record: `profiles`,
//! `orgs`, `config`, `info`, `completions`, `self-update`.

use clap::{CommandFactory, Parser};
use pk_cli_config::profile::command::{run_without_adopt, update_in, Change, DropEntry, ProfileHost};
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::info::{AuthInfo, CliInfo};
use pk_cli_core::{output, CliError};
use pk_cli_selfupdate::Updater;
use pk_med_records::{refuse_profile, require_profile, EarlierSignIns};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cli::*;
use crate::orgs::{self, Api, Org, Orgs};

const REPO: &str = "own-your-health/mycareplan-cli";
/// `info`'s profiles: health-records/v1 and documents/v1.
pub const PROFILES: &[&str] = &[pk_med_records::PROFILE, pk_cli_documents::PROFILE];

/// The config file: the profiles by name and the practices by name. No
/// secret, user name or patient id is in it.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    /// The logins, one per person's MyCarePlan account.
    #[serde(default, skip_serializing_if = "Profiles::is_empty")]
    pub profiles: Profiles,
    /// The practices, each by the API its app talks to.
    #[serde(default, skip_serializing_if = "Orgs::is_empty")]
    pub orgs: Orgs,
}

pub(crate) struct Ctx<'a> {
    pub cli: &'a Cli,
    pub store: ConfigStore,
}

impl Ctx<'_> {
    pub fn json(&self) -> bool {
        self.cli.common.json
    }

    pub fn quiet(&self) -> bool {
        self.cli.common.quiet
    }

    pub fn note(&self, msg: &str) {
        if !self.cli.common.quiet {
            eprintln!("{msg}");
        }
    }

    pub fn config(&self) -> Result<Config, CliError> {
        self.store.load::<Config>()
    }

    /// The profile a command signs in as: `--profile`, which must be given and
    /// configured. There is no default. mycareplan has had profiles from its first
    /// sign-in.
    fn profile(&self, cfg: &Config) -> Result<StoredProfile, CliError> {
        let given = self.cli.profile.profile.as_deref();
        require_profile(given, &cfg.profiles, BIN, EarlierSignIns::Never)
    }

    /// For a command that uses no one profile's sign-in: `--profile` is exit 2.
    fn no_profile(&self, command: &str) -> Result<(), CliError> {
        refuse_profile(self.cli.profile.profile.as_deref(), BIN, command)
    }
}

pub fn main() {
    // A reader that closes the pipe early (`mycareplan api ... | head`) ends the
    // process quietly, as it does any Unix tool, instead of a panic in
    // println!.
    #[cfg(unix)]
    // SAFETY: called first, before any thread starts; it only resets the
    // disposition Rust's runtime set for SIGPIPE back to the default.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    if let Err(e) = run(&cli) {
        std::process::exit(output::fail(&e, cli.common.json));
    }
}

fn store(cli: &Cli) -> ConfigStore {
    ConfigStore::new(BIN).with_override(cli.config.clone())
}

pub fn run(cli: &Cli) -> Result<(), CliError> {
    let ctx = Ctx { cli, store: store(cli) };
    match &cli.command {
        Command::Auth(AuthCmd::Reset { force }) => {
            ctx.no_profile("auth reset")?;
            let load = || configured(&ctx.store);
            crate::auth::reset(*force, cli.common.interactive(), ctx.json(), ctx.quiet(), load)
        }
        Command::Auth(cmd) => {
            let org_arg = match cmd {
                AuthCmd::Login(l) => &l.org,
                AuthCmd::Status(o) | AuthCmd::Logout(o) => o,
                AuthCmd::Reset { .. } => unreachable!("handled above"),
            };
            let cfg = ctx.config()?;
            let profile = ctx.profile(&cfg)?;
            let (org_name, org) = orgs::resolve(org_arg.org.as_deref(), &cfg.orgs)?;
            match cmd {
                AuthCmd::Login(args) => {
                    crate::auth::login(args, &profile, &org_name, org, ctx.json(), ctx.quiet(), || {
                        configured(&ctx.store)
                    })
                }
                AuthCmd::Status(_) => crate::auth::status(&profile, &org_name, ctx.json(), ctx.quiet()),
                AuthCmd::Logout(_) => crate::auth::logout(&profile, &org_name, ctx.json(), ctx.quiet()),
                AuthCmd::Reset { .. } => unreachable!("handled above"),
            }
        }
        Command::Api(args) => {
            // The method first, so a write never reaches the vault.
            if !args.method.eq_ignore_ascii_case("GET") {
                return Err(CliError::Usage(format!(
                    "`{}`: mycareplan is read-only and sends GET alone",
                    args.method
                )));
            }
            let cfg = ctx.config()?;
            let profile = ctx.profile(&cfg)?;
            let (org_name, org) = orgs::resolve(args.org.org.as_deref(), &cfg.orgs)?;
            let mut reader = crate::auth::Reader::open(store(cli), &profile, &org_name, org, ctx.quiet())?;
            crate::auth::api(
                &mut reader,
                &args.method,
                &args.path,
                args.output.as_deref(),
                ctx.quiet(),
            )
        }
        Command::Patients(_) | Command::Records(_) | Command::Documents(_) => {
            let org_arg = match &cli.command {
                Command::Patients(crate::cli::PatientsCmd::List(o)) => o,
                Command::Records(crate::cli::RecordsCmd::Export(a)) => &a.org,
                Command::Documents(crate::cli::DocumentsCmd::List { org, .. })
                | Command::Documents(crate::cli::DocumentsCmd::Download { org, .. }) => org,
                _ => unreachable!("matched above"),
            };
            crate::read::check_args(&cli.command, ctx.json())?;
            let cfg = ctx.config()?;
            let profile = ctx.profile(&cfg)?;
            let (org_name, org) = orgs::resolve(org_arg.org.as_deref(), &cfg.orgs)?;
            let mut reader = crate::auth::Reader::open(store(cli), &profile, &org_name, org, ctx.quiet())?;
            crate::read::run(&cli.command, &mut reader, &org_name, org, ctx.json(), ctx.quiet())
        }
        Command::Profiles(cmd) => {
            ctx.no_profile("profiles")?;
            run_without_adopt(cmd, &Host(&ctx), &cli.common)
        }
        Command::Orgs(cmd) => {
            ctx.no_profile("orgs")?;
            orgs_cmd(&ctx, cmd)
        }
        Command::Config(cmd) => {
            ctx.no_profile("config")?;
            config(&ctx, cmd)
        }
        Command::SelfUpdate(args) => {
            ctx.no_profile("self-update")?;
            Updater {
                repo: REPO.into(),
                binary: BIN.into(),
                target: env!("BUILD_TARGET").into(),
                current: env!("CARGO_PKG_VERSION").into(),
            }
            .run(args, ctx.json(), ctx.quiet())
        }
        Command::Completions { shell } => {
            ctx.no_profile("completions")?;
            clap_complete::generate(*shell, &mut Cli::command(), BIN, &mut std::io::stdout());
            Ok(())
        }
        Command::Info => {
            ctx.no_profile("info")?;
            output::json(&serde_json::to_value(info()).expect("CliInfo serializes"));
            Ok(())
        }
    }
}

/// `info`: cli-info/v1, with the health-records/v1 and documents/v1
/// profiles and `login-profiles`, since every command that reads MyCarePlan
/// takes `--profile`.
pub fn info() -> CliInfo {
    CliInfo::new(
        BIN,
        env!("CARGO_PKG_VERSION"),
        &format!("https://github.com/{REPO}"),
        AuthInfo {
            required: true,
            method: "password".into(),
            login_hint: Some(format!(
                "{BIN} auth login --profile <NAME> --org <PRACTICE> --username <NAME> --stdin"
            )),
        },
        &[
            "profiles",
            "orgs",
            "patients",
            "records",
            "documents",
            "api",
            pk_med_records::LOGIN_PROFILES,
        ],
    )
    .with_profiles(PROFILES)
    .with_build(pk_cli_core::build_info!())
}

// -------------------------------------------------------------- profiles

/// The profiles in the config as it is now.
pub(crate) fn configured(store: &ConfigStore) -> Result<Profiles, CliError> {
    Ok(store.load::<Config>()?.profiles)
}

/// What mycareplan keeps for a profile beside its config entry: a vault entry per practice,
/// under its storage name.
struct Host<'a>(&'a Ctx<'a>);

impl ProfileHost for Host<'_> {
    type Help = crate::cli::Help;
    fn bin(&self) -> &str {
        BIN
    }
    fn load(&self) -> Result<Profiles, CliError> {
        configured(&self.0.store)
    }
    fn save(&self, profiles: &Profiles) -> Result<(), CliError> {
        self.update(&mut |now| {
            *now = profiles.clone();
            Ok(())
        })
    }
    fn update(&self, change: Change<'_>) -> Result<(), CliError> {
        update_in(&self.0.store, |cfg: &mut Config| &mut cfg.profiles, change)
    }
    fn remove_data(&self, gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
        let cfg = self.0.config()?;
        let orgs: Vec<&str> = cfg.orgs.keys().map(String::as_str).collect();
        crate::auth::remove_login(gone, &orgs, drop_entry)
    }
    fn leftovers(&self, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
        crate::auth::leftovers(args, found)
    }
    fn remove_leftover(&self, left: &Leftover) -> Result<(), CliError> {
        crate::auth::remove_leftover(left)
    }
}

// ------------------------------------------------------------------ orgs

fn orgs_cmd(ctx: &Ctx, cmd: &OrgsCmd) -> Result<(), CliError> {
    match cmd {
        OrgsCmd::List => {
            let cfg = ctx.config()?;
            let items: Vec<_> = cfg
                .orgs
                .iter()
                .map(|(name, o)| json!({ "name": name, "api": o.api.as_str() }))
                .collect();
            if ctx.json() {
                output::json(&json!({ "schema": "org-list/v1", "orgs": items }));
            } else if items.is_empty() {
                ctx.note(&format!("no practices: `{BIN} orgs add <NAME>`"));
            } else {
                for (name, o) in &cfg.orgs {
                    println!("{name}\t{}", o.api.as_str());
                }
            }
            Ok(())
        }
        OrgsCmd::Add(args) => {
            let name = orgs::parse_name(&args.name)?;
            let api = match &args.api {
                Some(a) => Api::parse(a)?,
                None => Api::default(),
            };
            let cfg = ctx.config()?;
            let replaced = match cfg.orgs.get(&name) {
                Some(o) if o.api == api => {
                    output::emit(
                        ctx.json(),
                        "org-add",
                        json!({ "org": name, "api": api.as_str(), "added": false }),
                        |_| ctx.note(&format!("practice {name} is already configured")),
                    );
                    return Ok(());
                }
                Some(_) => {
                    if !crate::session::LoginStore::open()?
                        .profiles_at(&cfg.profiles, &name)?
                        .is_empty()
                    {
                        return Err(CliError::Usage(format!(
                            "practice `{name}` has stored sign-ins at another API; `{BIN} orgs remove {name}` after \
                             their `auth logout`, then add it again"
                        )));
                    }
                    true
                }
                None => false,
            };
            let org = Org { api: api.clone() };
            ctx.store.update(|cfg: &mut Config| {
                cfg.orgs.insert(name.clone(), org);
                Ok(())
            })?;
            output::emit(
                ctx.json(),
                "org-add",
                json!({ "org": name, "api": api.as_str(), "added": true, "replaced": replaced }),
                |_| {
                    ctx.note(&format!(
                        "added practice {name}; sign in with `{BIN} auth login --profile <NAME> --org {name} --username \
                         <NAME> --stdin`"
                    ))
                },
            );
            Ok(())
        }
        OrgsCmd::Remove { name } => {
            let name = orgs::parse_name(name)?;
            let cfg = ctx.config()?;
            if !cfg.orgs.contains_key(&name) {
                return Err(CliError::NotFound(format!("no practice `{name}`"))
                    .with_remedy(format!("`{BIN} orgs list` shows the configured ones")));
            }
            let holders = crate::session::LoginStore::open()?.profiles_at(&cfg.profiles, &name)?;
            if !holders.is_empty() {
                return Err(CliError::Usage(format!(
                    "profile(s) {} still have a sign-in stored for `{name}`; `{BIN} auth logout --profile <NAME> --org \
                     {name}` first",
                    holders.join(", ")
                )));
            }
            ctx.store.update(|cfg: &mut Config| {
                cfg.orgs.remove(&name);
                Ok(())
            })?;
            output::emit(
                ctx.json(),
                "org-remove",
                json!({ "org": name, "removed": true }),
                |_| ctx.note(&format!("removed practice {name}")),
            );
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- config

fn config(ctx: &Ctx, cmd: &ConfigCmd) -> Result<(), CliError> {
    match cmd {
        ConfigCmd::Path => {
            let path = ctx.store.path()?;
            if ctx.json() {
                output::json(&json!({ "schema": "config-path/v1", "path": path.display().to_string() }));
            } else {
                println!("{}", path.display());
            }
            Ok(())
        }
        ConfigCmd::Show => {
            let cfg = ctx.config()?;
            let v = serde_json::to_value(&cfg).unwrap_or_default();
            if ctx.json() {
                let mut v = v;
                v["schema"] = "config/v1".into();
                output::json(&v);
            } else if v.as_object().is_some_and(|o| o.is_empty()) {
                ctx.note(&format!("no settings (`{BIN} profiles add <NAME>` adds a profile)"));
            } else {
                output::render(&v);
            }
            Ok(())
        }
    }
}
