//! Every command names its login, and nothing picks one silently
//! (medical-common DESIGN.md §1.1). The tests are pk-med-records'; this is
//! mycareplan's command table.

use clap::CommandFactory;
use pk_med_records::test_util::commands::{Commands, Needs::*};

fn commands() -> Commands {
    Commands::new(
        env!("CARGO_BIN_EXE_mycareplan"),
        mycareplan::cli::Cli::command(),
        // The arguments leave only the command's login missing.
        &[
            ("auth login", &["--username", "u", "--stdin", "--org", "clinic"], Login),
            ("auth status", &["--org", "clinic"], Login),
            ("auth retry", &["--org", "clinic", "--force"], Login),
            ("auth logout", &["--org", "clinic"], Login),
            ("auth reset", &[], Nothing),
            ("auth key", &[], Nothing),
            ("patients list", &["--org", "clinic"], Records),
            ("records export", &["--ndjson", "--org", "clinic"], Records),
            ("documents list", &["--org", "clinic"], Records),
            ("documents download", &["doc-1", "--org", "clinic"], Records),
            ("api", &["GET", "/x", "--org", "clinic"], Login),
            ("profiles list", &[], Nothing),
            ("profiles add", &["adult9"], Nothing),
            ("profiles rename", &["adult1", "adult9"], Nothing),
            ("profiles remove", &["adult1"], Nothing),
            ("profiles leftovers", &[], Nothing),
            ("orgs list", &[], Nothing),
            ("orgs add", &["clinic"], Nothing),
            ("orgs remove", &["clinic"], Nothing),
            ("config path", &[], Nothing),
            ("config show", &[], Nothing),
            ("self-update", &["--check"], Nothing),
            ("completions", &["bash"], Nothing),
            ("info", &[], Nothing),
        ],
    )
    // `auth status` needs a practice, which the tests configure none of.
    .reads_a_sign_in(&["profiles", "leftovers"])
}

pk_med_records::command_tests!(commands());
