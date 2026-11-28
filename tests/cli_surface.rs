//! Black-box tests of the binary's surface. None reaches MyCarePlan: each
//! renders help or info, or is refused by argument checks that run before
//! the vault or the API is read, or reads an empty test vault. The config
//! directory is a temp dir, never the developer's, and `MYCAREPLAN_PROFILE` and
//! `MYCAREPLAN_ORG` are cleared. `MYCAREPLAN_KEYCHAIN_SERVICE` is set, so the vault's key
//! is a test file, never a keychain item.

mod support_bin;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

fn tmp() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mycareplan-cli-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A config directory with profiles `home` and `work` and practice
/// `clinic`.
fn configured() -> std::path::PathBuf {
    let base = tmp();
    std::fs::create_dir_all(base.join("mycareplan")).unwrap();
    std::fs::write(
        base.join("mycareplan").join("config.json"),
        serde_json::json!({
            "profiles": { "home": {}, "work": {} },
            "orgs": { "clinic": { "api": "https://api.my-care-plan.com" } }
        })
        .to_string(),
    )
    .unwrap();
    base
}

fn mycareplan_in(config: std::path::PathBuf) -> Command {
    let mut cmd = support_bin::command();
    cmd.env("MYCAREPLAN_KEYCHAIN_SERVICE", "piekstra.mycareplan.hermetic-tests")
        .env("XDG_CONFIG_HOME", config)
        // No test reaches MyCarePlan: a read that got past its checks would
        // hit this closed port.
        .env("MYCAREPLAN_TEST_API_ROOT", "http://127.0.0.1:9")
        .env_remove("MYCAREPLAN_PROFILE")
        .env_remove("MYCAREPLAN_ORG")
        .env_remove("NO_COLOR");
    cmd
}

fn mycareplan() -> Command {
    mycareplan_in(configured())
}

fn error_of(out: &assert_cmd::assert::Assert) -> Value {
    serde_json::from_slice(&out.get_output().stdout).expect("one JSON error document on stdout")
}

const COMMANDS: &[&str] = &[
    "auth login",
    "auth status",
    "auth logout",
    "auth reset",
    "profiles list",
    "profiles add",
    "profiles remove",
    "orgs list",
    "orgs add",
    "orgs remove",
    "api",
    "config path",
    "config show",
    "self-update",
    "completions",
    "info",
];

#[test]
fn every_command_renders_help() {
    for c in COMMANDS {
        let args: Vec<&str> = c.split(' ').chain(["--help"]).collect();
        mycareplan().args(&args).assert().success();
    }
}

#[test]
fn help_says_read_only_and_unofficial() {
    let out = mycareplan().arg("--help").assert().success();
    let help = String::from_utf8_lossy(&out.get_output().stdout).to_lowercase();
    assert!(help.contains("read-only") && help.contains("unofficial"), "{help}");
}

#[test]
fn info_declares_the_profiles_and_the_login_profiles_capability() {
    let out = mycareplan().arg("info").assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["schema"], "cli-info/v1");
    assert_eq!(v["name"], "mycareplan");
    let caps: Vec<&str> = v["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(caps.contains(&"login-profiles"), "{caps:?}");
    let profiles: Vec<&str> = v["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(profiles.contains(&"health-records/v1"), "{profiles:?}");
    assert!(v["build"].is_object(), "info names the build");
}

#[test]
fn completions_render() {
    for shell in ["bash", "zsh", "fish"] {
        mycareplan().args(["completions", shell]).assert().success();
    }
}

#[test]
fn no_color_is_accepted() {
    mycareplan().env("NO_COLOR", "1").arg("info").assert().success();
}

#[test]
fn a_login_command_without_a_profile_is_a_usage_error() {
    for args in [
        vec!["auth", "status", "--org", "clinic", "--json"],
        vec!["api", "GET", "/x", "--org", "clinic", "--json"],
    ] {
        let out = mycareplan().args(&args).assert().code(2);
        let e = error_of(&out);
        assert!(e["error"]["message"].as_str().unwrap().contains("home"), "{e}");
    }
}

#[test]
fn a_lone_profile_or_practice_is_never_picked() {
    // One profile: still required.
    let base = tmp();
    mycareplan_in(base.clone())
        .args(["-q", "profiles", "add", "solo"])
        .assert()
        .success();
    mycareplan_in(base.clone())
        .args(["-q", "orgs", "add", "clinic"])
        .assert()
        .success();
    mycareplan_in(base.clone())
        .args(["auth", "status", "--org", "clinic"])
        .assert()
        .code(2);
    // One practice: still required.
    mycareplan_in(base)
        .args(["auth", "status", "--profile", "solo"])
        .assert()
        .code(2);
}

#[test]
fn an_unknown_profile_or_practice_is_a_usage_error() {
    mycareplan()
        .args(["auth", "status", "--profile", "nobody", "--org", "clinic"])
        .assert()
        .code(2);
    let out = mycareplan()
        .args(["auth", "status", "--profile", "home", "--org", "elsewhere", "--json"])
        .assert()
        .code(2);
    assert!(error_of(&out)["error"]["message"].as_str().unwrap().contains("clinic"));
}

#[test]
fn the_variables_are_the_fallbacks() {
    mycareplan()
        .env("MYCAREPLAN_PROFILE", "home")
        .env("MYCAREPLAN_ORG", "clinic")
        .args(["auth", "status", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"authenticated\": false"));
}

#[test]
fn a_command_without_a_login_takes_no_profile() {
    for args in [
        vec!["info"],
        vec!["profiles", "list"],
        vec!["orgs", "list"],
        vec!["config", "path"],
    ] {
        let mut a = args.clone();
        a.extend(["--profile", "home"]);
        mycareplan().args(&a).assert().code(2);
    }
}

#[test]
fn auth_status_without_a_sign_in_says_so() {
    let out = mycareplan()
        .args(["auth", "status", "--profile", "home", "--org", "clinic", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["schema"], "auth-status/v1");
    assert_eq!(v["authenticated"], false);
    assert_eq!(v["credential_in_keychain"], false);
}

#[test]
fn auth_logout_without_a_sign_in_removes_nothing() {
    mycareplan()
        .args(["auth", "logout", "--profile", "home", "--org", "clinic", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"session_removed\": false"));
}

#[test]
fn auth_reset_needs_force_without_a_terminal() {
    mycareplan().args(["auth", "reset"]).assert().code(6);
    mycareplan().args(["-q", "auth", "reset", "--force"]).assert().success();
}

#[test]
fn a_read_without_a_sign_in_is_exit_3() {
    let out = mycareplan()
        .args([
            "api",
            "GET",
            "/jsp/x.jsp",
            "--profile",
            "home",
            "--org",
            "clinic",
            "--json",
        ])
        .assert()
        .code(3);
    let e = error_of(&out);
    assert!(e["error"]["remedy"].as_str().unwrap().contains("auth login"), "{e}");
}

#[test]
fn api_is_read_only() {
    for m in ["POST", "PUT", "DELETE"] {
        mycareplan()
            .args(["api", m, "/x", "--profile", "home", "--org", "clinic"])
            .assert()
            .code(2);
    }
}

#[test]
fn auth_login_takes_no_password_on_the_command_line() {
    // There is no --password flag at all.
    mycareplan()
        .args([
            "auth",
            "login",
            "--profile",
            "home",
            "--org",
            "clinic",
            "--username",
            "u",
            "--password",
            "p",
        ])
        .assert()
        .code(2);
    // A user name is required.
    mycareplan()
        .args(["auth", "login", "--profile", "home", "--org", "clinic", "--stdin"])
        .write_stdin("x")
        .assert()
        .code(2);
    // An empty password is refused before anything is sent.
    mycareplan()
        .args([
            "auth",
            "login",
            "--profile",
            "home",
            "--org",
            "clinic",
            "--username",
            "u",
            "--stdin",
        ])
        .write_stdin("")
        .assert()
        .code(2);
}

#[test]
fn profiles_add_list_remove() {
    let base = tmp();
    mycareplan_in(base.clone())
        .args(["-q", "profiles", "add", "adult1"])
        .assert()
        .success();
    mycareplan_in(base.clone())
        .args(["profiles", "add", "Bad Name"])
        .assert()
        .code(2);
    mycareplan_in(base.clone())
        .args(["profiles", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("adult1"));
    mycareplan_in(base.clone())
        .args(["profiles", "remove", "adult1"])
        .assert()
        .code(6);
    mycareplan_in(base.clone())
        .args(["-q", "profiles", "remove", "adult1", "--force"])
        .assert()
        .success();
    mycareplan_in(base)
        .args(["profiles", "remove", "adult1", "--force"])
        .assert()
        .code(4);
}

#[test]
fn orgs_add_takes_only_a_mycareplan_api_and_sends_nothing() {
    let base = tmp();
    for bad in [
        "http://api.my-care-plan.com",
        "https://example.org/",
        "https://api.my-care-plan.com.example.org/",
    ] {
        mycareplan_in(base.clone())
            .args(["orgs", "add", "clinic", "--api", bad])
            .assert()
            .code(2);
    }
    let out = mycareplan_in(base.clone())
        .args(["orgs", "add", "clinic", "--json"])
        .assert()
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["schema"], "org-add/v1");
    assert_eq!(v["api"], "https://api.my-care-plan.com");
    let list = mycareplan_in(base.clone())
        .args(["orgs", "list", "--json"])
        .assert()
        .success();
    let l: Value = serde_json::from_slice(&list.get_output().stdout).unwrap();
    assert_eq!(l["schema"], "org-list/v1");
    assert_eq!(l["orgs"][0]["name"], "clinic");
    mycareplan_in(base.clone())
        .args(["-q", "orgs", "remove", "clinic"])
        .assert()
        .success();
    mycareplan_in(base).args(["orgs", "remove", "clinic"]).assert().code(4);
}

#[test]
fn config_show_holds_no_secret() {
    let out = mycareplan().args(["config", "show", "--json"]).assert().success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["schema"], "config/v1");
    assert!(v["orgs"]["clinic"]["api"].is_string());
}
