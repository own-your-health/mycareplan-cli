//! The command tree (piekstra-cli/1, health-records/v1, documents/v1).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use pk_cli_config::profile::command::ProfilesWithoutAdopt;
use pk_cli_config::profile::{FlagHelp, ProfileFlag};
use pk_cli_core::CommonArgs;
use pk_cli_secrets::{OpArgs, SecretSourceArgs};
use pk_cli_selfupdate::SelfUpdateArgs;

pub const BIN: &str = "mycareplan";

/// What `--profile`'s help says.
pub struct Help;

impl FlagHelp for Help {
    const ABOUT: &'static str =
        "The login to use, one per person's MyCarePlan account. Every command that uses a sign-in \
                                 (auth, patients, records, documents, api) requires it, except \
                                 `auth reset`, which covers every profile; `auth reset` and the other commands \
                                 refuse it. There is no default.";
    const SIGN_IN: &'static str = "auth login --profile <NAME> --org <PRACTICE> --username <USERNAME> --stdin";
}

/// A patient's own records from Qure4u's MyCarePlan app (which practices
/// brand as their own CarePlan app), read as the signed-in account.
/// Read-only; unofficial.
#[derive(Parser, Debug)]
#[command(name = BIN, version, long_version = pk_cli_core::version!(), about, long_about = None)]
pub struct Cli {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Override the config file location.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[command(flatten)]
    pub profile: ProfileFlag<Help>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// The MyCarePlan sign-in: one per --profile and --org.
    #[command(subcommand)]
    Auth(AuthCmd),
    /// The logins: one profile per person's MyCarePlan account: list,
    /// add, rename and remove them, and list what no profile has
    /// (profile-list/v1, profile-change/v1, profile-leftovers/v1). `remove`
    /// removes the sign-ins at the practices in this config; `leftovers` lists
    /// one stored through another --config.
    #[command(subcommand)]
    Profiles(ProfilesWithoutAdopt),
    /// The practices, each by a name of your own (org-list/v1).
    #[command(subcommand)]
    Orgs(OrgsCmd),
    /// The patient a MyCarePlan login is (patient-list/v1).
    #[command(subcommand)]
    Patients(PatientsCmd),
    /// The patient's records as a records-stream/v1 NDJSON stream.
    #[command(subcommand)]
    Records(RecordsCmd),
    /// What the app shows, each list as a JSON file (the messages as a text
    /// transcript), and the documents the patient signed, as PDFs
    /// (documents/v1).
    #[command(subcommand)]
    Documents(DocumentsCmd),
    /// One read of MyCarePlan's API as --profile and --org, printed as the
    /// API answers it: `GET <PATH>` under the API's address. Read-only: no
    /// other method is sent.
    Api(ApiArgs),
    /// Where the config file is, and what it holds.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Update to the latest release from GitHub.
    SelfUpdate(SelfUpdateArgs),
    /// Print a shell completion script.
    Completions { shell: Shell },
    /// Machine-readable capability discovery (cli-info/v1).
    Info,
}

/// The practice a command reads.
#[derive(Args, Debug, Clone)]
pub struct OrgArg {
    /// A practice added with `mycareplan orgs add <NAME>`.
    #[arg(long, value_name = "NAME")]
    pub org: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum AuthCmd {
    /// Sign in to MyCarePlan as --profile with the account's user name and
    /// password, and keep both and the session's tokens in mycareplan's vault:
    /// encrypted files under ~/.config/mycareplan/vault/, sealed with a key held in
    /// the OS keychain (auth-login/v1). A later command whose session has
    /// ended signs in again with them, without a person.
    ///
    /// The password comes from --stdin, --from-env <VAR>, --op
    /// <op://vault/item/field>, or a prompt at a terminal; never from the
    /// command line.
    Login(LoginCmd),
    /// Whether a sign-in is stored for --profile and --org, and when it was
    /// last used (auth-status/v1). Sends no request.
    Status(OrgArg),
    /// Send the stored password once more, after a try that did not sign in
    /// stopped the commands from doing so (auth-retry/v1): no answer came twice,
    /// or the password is right again. `auth status` says why they stopped. Asks
    /// first; without a terminal it needs --force (exit 6). For another password
    /// use `auth login --overwrite`.
    ///
    /// With nothing to retry it sends nothing and is exit 0: `sent` is false, and
    /// `signed_in` says only that a sign-in is stored.
    Retry {
        #[command(flatten)]
        org: OrgArg,
        /// Do not ask.
        #[arg(long)]
        force: bool,
    },
    /// Remove the stored user name, password and tokens for --profile and
    /// --org (auth-logout/v1).
    Logout(OrgArg),
    /// Remove every stored sign-in and the vault's key from the keychain
    /// (auth-reset/v1): the way out when the key is lost. Every --config shares
    /// the one vault, so the sign-ins of the others go too. Asks first; without
    /// a terminal it needs --force (exit 6).
    Reset {
        /// Do not ask.
        #[arg(long)]
        force: bool,
    },
    /// Read the vault's key from the keychain past every cache and say whether
    /// macOS had to ask (auth-key/v1). The first command to run after an
    /// install or an update, at the screen, choosing Always Allow. Exit 3
    /// (`key_not_read`) when the key was not given, or `--no-dialog` finds that
    /// the next read would ask.
    Key(pk_cli_auth::key::KeyArgs),
}

#[derive(Args, Debug)]
pub struct LoginCmd {
    #[command(flatten)]
    pub org: OrgArg,
    /// The MyCarePlan account's user name (not always its email address).
    #[arg(
        long,
        value_name = "USERNAME",
        conflicts_with = "username_op",
        required_unless_present = "username_op"
    )]
    pub username: Option<String>,
    /// Read the user name from 1Password (a secret reference such as
    /// op://Vault/Item/username), instead of --username.
    #[arg(long, value_name = "REFERENCE")]
    pub username_op: Option<pk_cli_secrets::OpRef>,
    #[command(flatten)]
    pub password: SecretSourceArgs,
    #[command(flatten)]
    pub op: OpArgs,
    /// Replace a sign-in already stored for the profile and practice.
    #[arg(long)]
    pub overwrite: bool,
}

#[derive(Subcommand, Debug)]
pub enum OrgsCmd {
    /// The configured practices (org-list/v1).
    #[command(visible_alias = "ls")]
    List,
    /// Add a practice whose app is MyCarePlan: the one the practice's
    /// website links as its CarePlan app, or a link to web.my-care-plan.com.
    /// Makes no request (org-add/v1).
    Add(OrgAddArgs),
    /// Remove a practice from the config (org-remove/v1). Fails while a
    /// profile still has a sign-in stored for it.
    Remove { name: String },
}

#[derive(Args, Debug)]
pub struct OrgAddArgs {
    /// Your own name for the practice: 1 to 32 lowercase letters, digits,
    /// `-` or `_`.
    pub name: String,
    /// The API the app talks to; leave it out for MyCarePlan's,
    /// https://api.my-care-plan.com.
    #[arg(long, value_name = "URL")]
    pub api: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum PatientsCmd {
    /// The login's patient, under an id derived from the account's user id.
    #[command(visible_alias = "ls")]
    List(OrgArg),
}

#[derive(Subcommand, Debug)]
pub enum RecordsCmd {
    /// Everything the app shows: past appointments as Encounters, known
    /// vitals as Observations, each list a DocumentReference with its Binary
    /// (JSON; the messages a text transcript), and each signed document's
    /// PDF, as records-stream/v1: on
    /// stdout with --ndjson (what `medrec import --from mycareplan` reads),
    /// or to DIR/records.ndjson with -o (test servers only).
    Export(ExportArgs),
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    #[command(flatten)]
    pub org: OrgArg,
    /// The patient, as `patients list` names it. A MyCarePlan login is one
    /// patient, so this only checks it.
    #[arg(long, value_name = "ID")]
    pub patient: Option<String>,
    /// Only signed documents, Encounters and Observations dated on or after
    /// this day (YYYY-MM-DD). The lists are always written: each is the list
    /// as of today.
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub since: Option<String>,
    /// Write the stream to stdout.
    #[arg(long, conflicts_with = "output", required_unless_present = "output")]
    pub ndjson: bool,
    /// Write the stream to DIR/records.ndjson instead (records-export/v1 on
    /// stdout). For test servers only: real records go straight into medrec.
    #[arg(short, long, value_name = "DIR")]
    pub output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum DocumentsCmd {
    /// The lists the app shows, then the signed documents, newest first
    /// (document-list/v1). Lists without downloading. With --since or
    /// --until, only signed documents are listed: a list has no date.
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        org: OrgArg,
        #[command(flatten)]
        range: pk_cli_documents::RangeArgs,
    },
    /// Save one document (`documents download <ID> [-o <PATH>]`, `-o -`
    /// for stdout, without -o its own name in the current directory) or
    /// every one (`--all [-o <DIR>]`).
    #[command(visible_alias = "get")]
    Download {
        #[command(flatten)]
        org: OrgArg,
        /// A document id from `documents list`.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Every document, into the directory -o names.
        #[arg(long)]
        all: bool,
        /// The file (one document; `-` for stdout) or the directory (--all).
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
}

/// `mycareplan api GET <PATH>`: read-only, so the method is GET alone.
#[derive(Args, Debug, Clone)]
pub struct ApiArgs {
    #[command(flatten)]
    pub org: OrgArg,
    /// GET (any case). No other method is sent.
    pub method: String,
    /// A path under the API's root (leading /, e.g. /api/user/account), or
    /// a URL on the API's host.
    pub path: String,
    /// Write the answer's body to this file instead of stdout.
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Print the config file path.
    Path,
    /// Show the configuration: the profiles and the practices. It holds no
    /// secret.
    Show,
}
