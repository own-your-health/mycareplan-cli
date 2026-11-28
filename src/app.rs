//! The command dispatch, and the commands that read no record: `profiles`,
//! `orgs`, `config`, `info`, `completions`, `self-update`.

use clap::{CommandFactory, FromArgMatches};
use pk_cli_config::profile::{ProfileName, Profiles};
use pk_cli_config::ConfigStore;
use pk_cli_core::info::{AuthInfo, CliInfo};
use pk_cli_core::{output, CliError};
use pk_cli_selfupdate::Updater;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cli::*;
use crate::orgs::{self, Api, Org, Orgs};
use crate::source;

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
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    cli.profile_flag = source::given_on_line(&matches);
    if let Err(e) = run(&cli) {
        std::process::exit(output::fail(&e, cli.common.json));
    }
}

pub fn run(cli: &Cli) -> Result<(), CliError> {
    let ctx = Ctx {
        cli,
        store: ConfigStore::new(BIN).with_override(cli.config.clone()),
    };
    match &cli.command {
        Command::Auth(AuthCmd::Reset { force }) => {
            source::no_profile(cli, "auth reset")?;
            crate::auth::reset(*force, cli.common.interactive(), ctx.json(), ctx.quiet())
        }
        Command::Auth(cmd) => {
            let org_arg = match cmd {
                AuthCmd::Login(l) => &l.org,
                AuthCmd::Status(o) | AuthCmd::Logout(o) => o,
                AuthCmd::Reset { .. } => unreachable!("handled above"),
            };
            let cfg = ctx.config()?;
            let profile = source::login_profile(cli, &cfg.profiles)?;
            let (org_name, org) = orgs::resolve(org_arg.org.as_deref(), &cfg.orgs)?;
            match cmd {
                AuthCmd::Login(args) => crate::auth::login(args, &profile, &org_name, org, ctx.json(), ctx.quiet()),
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
            let profile = source::login_profile(cli, &cfg.profiles)?;
            let (org_name, org) = orgs::resolve(args.org.org.as_deref(), &cfg.orgs)?;
            let mut reader = crate::auth::Reader::open(&profile, &org_name, org, ctx.quiet())?;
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
            let profile = source::login_profile(cli, &cfg.profiles)?;
            let (org_name, org) = orgs::resolve(org_arg.org.as_deref(), &cfg.orgs)?;
            let mut reader = crate::auth::Reader::open(&profile, &org_name, org, ctx.quiet())?;
            crate::read::run(&cli.command, &mut reader, &org_name, org, ctx.json(), ctx.quiet())
        }
        Command::Profiles(cmd) => {
            source::no_profile(cli, "profiles")?;
            profiles_cmd(&ctx, cmd)
        }
        Command::Orgs(cmd) => {
            source::no_profile(cli, "orgs")?;
            orgs_cmd(&ctx, cmd)
        }
        Command::Config(cmd) => {
            source::no_profile(cli, "config")?;
            config(&ctx, cmd)
        }
        Command::SelfUpdate(args) => {
            source::no_profile(cli, "self-update")?;
            Updater {
                repo: REPO.into(),
                binary: BIN.into(),
                target: env!("BUILD_TARGET").into(),
                current: env!("CARGO_PKG_VERSION").into(),
            }
            .run(args, ctx.json(), ctx.quiet())
        }
        Command::Completions { shell } => {
            source::no_profile(cli, "completions")?;
            clap_complete::generate(*shell, &mut Cli::command(), BIN, &mut std::io::stdout());
            Ok(())
        }
        Command::Info => {
            source::no_profile(cli, "info")?;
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

fn profiles_cmd(ctx: &Ctx, cmd: &ProfilesCmd) -> Result<(), CliError> {
    match cmd {
        ProfilesCmd::List => {
            let list = ctx.config()?.profiles.list();
            if ctx.json() {
                output::json(&serde_json::to_value(&list).unwrap_or_default());
            } else if list.profiles.is_empty() {
                ctx.note(&format!(
                    "no profiles: `{BIN} profiles add <NAME>`, one per MyCarePlan account"
                ));
            } else {
                for p in &list.profiles {
                    println!("{}", p.name);
                }
            }
            Ok(())
        }
        ProfilesCmd::Add { name } => {
            let name = ProfileName::parse(name)?;
            let mut cfg = ctx.config()?;
            let added = cfg.profiles.add(name.clone());
            if added {
                ctx.store.save(&cfg)?;
            }
            output::emit(
                ctx.json(),
                "profile-add",
                json!({ "profile": name.as_str(), "added": added }),
                |_| {
                    ctx.note(&if added {
                        format!(
                            "added profile {name}; sign in with `{BIN} auth login --profile {name} --org <PRACTICE> \
                             --username <NAME> --stdin`"
                        )
                    } else {
                        format!("profile {name} is already configured")
                    })
                },
            );
            Ok(())
        }
        ProfilesCmd::Remove { name, force } => {
            let name = ProfileName::parse(name)?;
            pk_cli_core::confirm::require_confirmable(*force, ctx.cli.common.interactive(), "remove a profile")?;
            if !ctx.config()?.profiles.contains(&name) {
                return Err(CliError::NotFound(format!("no profile `{name}`"))
                    .with_remedy(format!("`{BIN} profiles list` shows the configured ones")));
            }
            pk_cli_core::confirm::confirm(
                *force,
                &format!("Remove profile {name} and every sign-in stored for it?"),
            )?;
            let removed = crate::auth::forget_profile(&name)?;
            let mut cfg = ctx.config()?;
            cfg.profiles.remove(&name);
            ctx.store.save(&cfg)?;
            output::emit(
                ctx.json(),
                "profile-remove",
                json!({ "profile": name.as_str(), "sign_ins_removed": removed }),
                |_| {
                    ctx.note(&format!(
                        "removed profile {name} and {} stored sign-in(s)",
                        removed.len()
                    ))
                },
            );
            Ok(())
        }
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
            let mut cfg = ctx.config()?;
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
                    if !crate::session::LoginStore::open()?.profiles_at(&name)?.is_empty() {
                        return Err(CliError::Usage(format!(
                            "practice `{name}` has stored sign-ins at another API; `{BIN} orgs remove {name}` after \
                             their `auth logout`, then add it again"
                        )));
                    }
                    true
                }
                None => false,
            };
            cfg.orgs.insert(name.clone(), Org { api: api.clone() });
            ctx.store.save(&cfg)?;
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
            let mut cfg = ctx.config()?;
            if !cfg.orgs.contains_key(&name) {
                return Err(CliError::NotFound(format!("no practice `{name}`"))
                    .with_remedy(format!("`{BIN} orgs list` shows the configured ones")));
            }
            let holders = crate::session::LoginStore::open()?.profiles_at(&name)?;
            if !holders.is_empty() {
                return Err(CliError::Usage(format!(
                    "profile(s) {} still have a sign-in stored for `{name}`; `{BIN} auth logout --profile <NAME> --org \
                     {name}` first",
                    holders.join(", ")
                )));
            }
            cfg.orgs.remove(&name);
            ctx.store.save(&cfg)?;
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
