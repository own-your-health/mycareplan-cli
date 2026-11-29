//! The sign-in and reads against the mock API (tests/support), through the
//! binary. Every run uses an empty test keychain service and a temp config,
//! so nothing here reads the owner's keychain or vault, and the API is a
//! server on 127.0.0.1.

mod support;
mod support_bin;

use assert_cmd::Command;
use serde_json::Value;
use support::{Mock, PASSWORD, PDF, USERNAME};

fn tmp() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mycareplan-e2e-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A config with profile `home` and practice `clinic`, read through the
/// mock.
struct Env {
    config: std::path::PathBuf,
    mock: Mock,
}

impl Env {
    fn new() -> Env {
        let env = Env {
            config: tmp(),
            mock: Mock::start(),
        };
        env.cmd().args(["-q", "profiles", "add", "home"]).assert().success();
        env.cmd().args(["-q", "orgs", "add", "clinic"]).assert().success();
        env
    }

    fn cmd(&self) -> Command {
        let mut cmd = support_bin::command();
        cmd.env("MYCAREPLAN_KEYCHAIN_SERVICE", "piekstra.mycareplan.hermetic-tests")
            .env("XDG_CONFIG_HOME", &self.config)
            .env("MYCAREPLAN_TEST_API_ROOT", &self.mock.root)
            .env_remove("MYCAREPLAN_PROFILE")
            .env_remove("MYCAREPLAN_ORG");
        cmd
    }

    fn login(&self, password: &str) -> assert_cmd::assert::Assert {
        self.cmd()
            .args([
                "auth",
                "login",
                "--profile",
                "home",
                "--org",
                "clinic",
                "--username",
                USERNAME,
                "--stdin",
                "--json",
            ])
            .write_stdin(password)
            .assert()
    }

    fn read(&self, args: &[&str]) -> Command {
        let mut c = self.cmd();
        c.args(args).args(["--profile", "home", "--org", "clinic"]);
        c
    }
}

fn signed_in() -> Env {
    let env = Env::new();
    env.login(PASSWORD).success();
    env
}

fn json_of(out: &assert_cmd::assert::Assert) -> Value {
    serde_json::from_slice(&out.get_output().stdout).expect("one JSON document on stdout")
}

fn lines(out: &assert_cmd::assert::Assert) -> Vec<Value> {
    String::from_utf8_lossy(&out.get_output().stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("each line is JSON"))
        .collect()
}

fn count(lines: &[Value], kind: &str) -> usize {
    lines.iter().filter(|v| v["resourceType"] == kind).count()
}

#[test]
fn a_sign_in_is_stored_and_reads_go_through() {
    let env = Env::new();
    let out = env.login(PASSWORD).success();
    assert_eq!(json_of(&out)["schema"], "auth-login/v1");
    assert_eq!(env.mock.password_grants(), 1);

    let status = env.read(&["auth", "status", "--json"]).assert().success();
    let v = json_of(&status);
    assert_eq!(v["authenticated"], true);
    assert_eq!(v["session_valid"], true);
    assert_eq!(v["renews"], true);
    assert!(v["lasts_secs"].is_null());

    let a = env.read(&["api", "GET", "/api/user/account"]).assert().success();
    let account: Value = serde_json::from_slice(&a.get_output().stdout).unwrap();
    assert_eq!(account["id"], 1001);
    // The web app's page and script were read with no credential; the token
    // endpoint with the client's Basic; reads with the bearer alone.
    let reqs = env.mock.requests();
    let auth = env.mock.auth_headers();
    for (r, h) in reqs.iter().zip(&auth) {
        if r.starts_with("GET /login") || r.starts_with("GET /main.") {
            assert_eq!(h, "-", "{r}");
        } else if r.starts_with("POST /oauth/") {
            assert!(h.starts_with("Basic "), "{r}");
        } else {
            assert!(h.starts_with("Bearer "), "{r}");
        }
    }
}

#[test]
fn a_wrong_password_is_exit_3_and_stores_nothing() {
    let env = Env::new();
    env.login("not the password").code(3);
    let st = env.read(&["auth", "status", "--json"]).assert().success();
    assert_eq!(json_of(&st)["authenticated"], false);
    env.read(&["api", "GET", "/api/user/account"]).assert().code(3);
}

#[test]
fn two_factor_sign_in_is_exit_3_naming_it() {
    let env = Env::new();
    env.mock.set(|s| s.second_factor = true);
    env.login(PASSWORD)
        .code(3)
        .stdout(predicates::str::contains("two-factor"));
}

#[test]
fn an_ended_token_is_renewed_with_the_refresh_token() {
    let env = signed_in();
    env.mock.expire_access();
    env.read(&["api", "GET", "/api/user/account"]).assert().success();
    assert_eq!(env.mock.refresh_grants(), 1);
    assert_eq!(env.mock.password_grants(), 1, "no new password sign-in");
    // The renewed token is kept: the next read needs no grant.
    env.read(&["api", "GET", "/api/user/account"]).assert().success();
    assert_eq!(env.mock.refresh_grants(), 1);
}

#[test]
fn a_token_that_ended_by_its_clock_is_renewed_before_the_read() {
    let env = Env::new();
    env.mock.set(|s| s.expires_in = 10);
    env.login(PASSWORD).success();
    env.read(&["api", "GET", "/api/user/account"]).assert().success();
    assert_eq!(env.mock.refresh_grants(), 1);
    assert_eq!(env.mock.password_grants(), 1);
    // Renewed before the read: no read was refused first.
    let refused_first = env
        .mock
        .requests()
        .iter()
        .filter(|r| r.starts_with("GET /api/user/account"))
        .count();
    assert_eq!(refused_first, 1);
}

#[test]
fn a_refused_refresh_signs_in_again_with_the_password() {
    let env = signed_in();
    env.mock.expire_access();
    env.mock.set(|s| s.refuse_refresh = true);
    env.read(&["api", "GET", "/api/user/account"]).assert().success();
    assert_eq!(env.mock.password_grants(), 2);
}

#[test]
fn a_failed_renewal_is_the_runs_only_one() {
    let env = signed_in();
    env.mock.expire_access();
    env.mock.set(|s| {
        s.refuse_refresh = true;
        s.sign_in_broken = true;
    });
    env.read(&["api", "GET", "/api/user/account"]).assert().code(5);
    assert_eq!(env.mock.password_grants(), 2);
}

#[test]
fn a_second_login_needs_overwrite_and_logout_removes_it() {
    let env = signed_in();
    env.login(PASSWORD).code(2);
    env.cmd()
        .args([
            "auth",
            "login",
            "--profile",
            "home",
            "--org",
            "clinic",
            "--username",
            USERNAME,
            "--stdin",
            "--overwrite",
        ])
        .write_stdin(PASSWORD)
        .assert()
        .success();
    let out = env.read(&["auth", "logout", "--json"]).assert().success();
    assert_eq!(json_of(&out)["session_removed"], true);
    env.read(&["api", "GET", "/api/user/account"]).assert().code(3);
}

#[test]
fn a_practice_with_a_stored_sign_in_is_not_removed() {
    let env = signed_in();
    env.cmd().args(["orgs", "remove", "clinic"]).assert().code(2);
    env.read(&["auth", "logout"]).assert().success();
    env.cmd().args(["orgs", "remove", "clinic"]).assert().success();
}

#[test]
fn reads_stay_on_the_api_and_send_only_get() {
    let env = signed_in();
    let before = env.mock.requests().len();
    for path in [
        "https://example.org/api/x",
        "http://127.0.0.1:1/api/x",
        "api/user/account",
    ] {
        env.read(&["api", "GET", path]).assert().code(2);
    }
    env.read(&["api", "POST", "/api/user/account"]).assert().code(2);
    assert_eq!(env.mock.requests().len(), before, "nothing was sent");
}

#[test]
fn the_export_streams_the_lists_and_the_files() {
    let env = signed_in();
    let out = env.read(&["records", "export", "--ndjson"]).assert().success();
    let l = lines(&out);
    let header = &l[0];
    assert_eq!(header["schema"], "records-stream/v1");
    assert_eq!(header["method"], "portal");
    assert_eq!(header["organization"]["name"], "Example Family Clinic");
    let trailer = l.last().unwrap();
    assert_eq!(trailer["schema"], "records-stream-end/v1");
    assert_eq!(trailer["complete"], true, "{trailer}");
    assert_eq!(count(&l, "Organization"), 1);
    assert_eq!(count(&l, "Patient"), 1);
    // Five lists (appointments, messages, vitals, signed documents, the
    // practice's documents) and three files: one link in both lists is one
    // file, and the item without an attachment is none.
    assert_eq!(count(&l, "DocumentReference"), 8);
    assert_eq!(count(&l, "Binary"), 8);
    for v in l.iter().filter(|v| v.get("resourceType").is_some()) {
        assert_eq!(v["meta"]["source"], "mycareplan:api", "{v}");
        assert_eq!(v["meta"]["tag"][0]["code"], "mapped-from-patient-app");
    }
    let pid = header["patient"]["id"].as_str().unwrap();
    assert!(!pid.contains(support::USER_ID));
    let files: Vec<&Value> = l
        .iter()
        .filter(|v| v["resourceType"] == "Binary" && v["contentType"] == "application/pdf")
        .collect();
    assert_eq!(files.len(), 3);
    use base64::Engine;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(files[0]["data"].as_str().unwrap())
            .unwrap(),
        PDF
    );
    // The messages are a transcript, oldest first.
    let messages = l
        .iter()
        .find(|v| v["resourceType"] == "Binary" && v["id"] == "message-threads")
        .unwrap();
    assert_eq!(messages["contentType"], "text/plain");
    let text = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(messages["data"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let (q, r) = (
        text.find("An invented question.").unwrap(),
        text.find("An invented reply.").unwrap(),
    );
    assert!(q < r, "{text}");
    assert!(text.contains("Example Front Desk"), "{text}");
    let threads_ref = l
        .iter()
        .find(|v| v["resourceType"] == "DocumentReference" && v["id"] == "message-threads")
        .unwrap();
    assert_eq!(threads_ref["content"][0]["attachment"]["contentType"], "text/plain");
    // The past appointment is an Encounter; the future one stays in the list.
    assert_eq!(count(&l, "Encounter"), 1);
    let enc = l.iter().find(|v| v["resourceType"] == "Encounter").unwrap();
    assert_eq!(enc["id"], "appt-501");
    assert_eq!(enc["subject"]["reference"], format!("Patient/{pid}"));
    assert_eq!(enc["period"]["start"], "2005-03-18T14:00:00Z");
    // Both vitals are Observations; the clinic's is performed by it.
    assert_eq!(count(&l, "Observation"), 2);
    let bp = l.iter().find(|v| v["id"] == "vital-602").unwrap();
    assert_eq!(bp["code"]["coding"][0]["code"], "85354-9");
    assert_eq!(bp["component"][0]["valueQuantity"]["value"], 111.0);
    assert_eq!(bp["performer"][0]["display"], "Example Family Clinic");
    let vitals = l
        .iter()
        .find(|v| v["resourceType"] == "Binary" && v["id"] == "vitals")
        .unwrap();
    let vitals: Value = serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(vitals["data"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(vitals.as_array().unwrap().len(), 2);
}

#[test]
fn threads_in_an_unknown_shape_are_a_skip_not_an_empty_transcript() {
    let env = signed_in();
    env.mock.set(|s| s.odd_threads = true);
    let out = env.read(&["records", "export", "--ndjson"]).assert().success();
    let l = lines(&out);
    let trailer = l.last().unwrap();
    assert!(
        l.iter()
            .all(|v| !(v["resourceType"] == "Binary" && v["id"] == "message-threads")),
        "no transcript"
    );
    let skips = trailer["skipped"].as_array().expect("skips");
    assert!(
        skips
            .iter()
            .any(|s| s["id"] == "message-threads" && s["code"] == "section_unreadable"),
        "{trailer}"
    );
    env.read(&["documents", "download", "message-threads", "-o", "-"])
        .assert()
        .code(5);
}

#[test]
fn a_thread_that_will_not_read_is_a_skip_and_fails_its_download() {
    use base64::Engine;
    let env = signed_in();
    env.mock.set(|s| s.odd_messages = true);
    let out = env.read(&["records", "export", "--ndjson"]).assert().success();
    let l = lines(&out);
    let trailer = l.last().unwrap();
    assert!(
        trailer["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "message-threads" && s["code"] == "thread_unreadable"),
        "{trailer}"
    );
    let bin = l
        .iter()
        .find(|v| v["resourceType"] == "Binary" && v["id"] == "message-threads")
        .unwrap();
    let text = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(bin["data"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(text.contains("1 thread(s) could not be read"), "{text}");
    let dir = tmp();
    let file = dir.join("threads.txt");
    env.read(&["documents", "download", "message-threads", "-o", file.to_str().unwrap()])
        .assert()
        .code(5);
    assert!(!file.exists(), "a partial transcript is not saved");
}

#[test]
fn a_thread_without_an_id_is_a_skip() {
    let env = signed_in();
    env.mock.set(|s| s.idless_thread = true);
    let out = env.read(&["records", "export", "--ndjson"]).assert().success();
    let l = lines(&out);
    let trailer = l.last().unwrap();
    assert!(
        trailer["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == "message-threads" && s["code"] == "section_unreadable"),
        "{trailer}"
    );
}

#[test]
fn a_file_that_will_not_download_is_a_skip() {
    let env = signed_in();
    env.mock.set(|s| s.broken_file = true);
    let out = env.read(&["records", "export", "--ndjson"]).assert().success();
    let l = lines(&out);
    let trailer = l.last().unwrap();
    assert_eq!(trailer["complete"], true);
    let skipped = trailer["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1, "{trailer}");
    assert_eq!(skipped[0]["code"], "file_unreadable");
    assert_eq!(count(&l, "DocumentReference"), 7);
}

#[test]
fn since_bounds_the_files() {
    let env = signed_in();
    let out = env
        .read(&["records", "export", "--ndjson", "--since", "2024-01-01"])
        .assert()
        .success();
    let l = lines(&out);
    assert_eq!(l[0]["since"], "2024-01-01");
    let pdfs = l
        .iter()
        .filter(|v| v["resourceType"] == "Binary" && v["contentType"] == "application/pdf")
        .count();
    assert_eq!(pdfs, 1);
    assert_eq!(count(&l, "DocumentReference"), 6);
    // The 2005 visit and vitals are before --since.
    assert_eq!(count(&l, "Encounter"), 0);
    assert_eq!(count(&l, "Observation"), 0);
    // On their own day they are kept.
    let out = env
        .read(&["records", "export", "--ndjson", "--since", "2005-03-18"])
        .assert()
        .success();
    let l = lines(&out);
    assert_eq!(count(&l, "Encounter"), 1);
    assert_eq!(count(&l, "Observation"), 2);
}

#[test]
fn the_export_can_go_to_a_directory_on_a_test_server() {
    let env = signed_in();
    let dir = tmp();
    let out = env
        .read(&["records", "export", "-o", dir.to_str().unwrap(), "--json"])
        .assert()
        .success();
    assert_eq!(json_of(&out)["schema"], "records-export/v1");
    assert!(dir.join("records.ndjson").exists());
}

#[test]
fn json_with_ndjson_is_a_usage_error_before_any_request() {
    let env = signed_in();
    let before = env.mock.requests().len();
    env.read(&["records", "export", "--ndjson", "--json"]).assert().code(2);
    env.read(&["records", "export", "--ndjson", "--since", "2024-13-01"])
        .assert()
        .code(2);
    assert_eq!(env.mock.requests().len(), before);
}

#[test]
fn a_patient_that_is_not_the_logins_is_exit_4_before_any_output() {
    let env = signed_in();
    env.read(&["records", "export", "--ndjson", "--patient", "someone-else"])
        .assert()
        .code(4)
        .stdout(predicates::str::contains("records-stream").not());
}

#[test]
fn patients_list_names_the_logins_patient() {
    let env = signed_in();
    let out = env.read(&["patients", "list", "--json"]).assert().success();
    let v = json_of(&out);
    assert_eq!(v["schema"], "patient-list/v1");
    let id = v["items"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        id,
        mycareplan::records::patient_id(mycareplan::orgs::DEFAULT_API, support::USER_ID)
    );
    env.read(&["records", "export", "--ndjson", "--patient", &id])
        .assert()
        .success();
}

#[test]
fn documents_list_and_download() {
    let env = signed_in();
    let out = env.read(&["documents", "list", "--json"]).assert().success();
    let v = json_of(&out);
    let docs = v["items"].as_array().unwrap();
    assert_eq!(v["total"], 8);
    assert_eq!(docs[0]["category"], "app data");
    let newest = docs.iter().find(|d| d["category"] == "signed document").unwrap();
    assert_eq!(newest["date"], "2024-02-03");
    assert_eq!(newest["name"], "Example intake form");

    let ranged = env
        .read(&["documents", "list", "--since", "2023-01-01", "--json"])
        .assert()
        .success();
    assert_eq!(json_of(&ranged)["total"], 2);

    let dir = tmp();
    let one = dir.join("one.pdf");
    env.read(&["documents", "download", "doc-501", "-o", one.to_str().unwrap()])
        .assert()
        .success();
    assert_eq!(std::fs::read(&one).unwrap(), PDF);
    env.read(&["documents", "download", "doc-999"]).assert().code(4);

    let all = dir.join("all");
    let out = env
        .read(&["documents", "download", "--all", "-o", all.to_str().unwrap(), "--json"])
        .assert()
        .success();
    let v = json_of(&out);
    assert_eq!(v["count"], 8, "{v}");
    assert!(all.join("vitals.json").exists());
}

#[test]
fn reading_commands_need_a_profile_and_a_practice() {
    let env = signed_in();
    for args in [
        vec!["records", "export", "--ndjson", "--org", "clinic"],
        vec!["documents", "list", "--org", "clinic"],
        vec!["patients", "list", "--org", "clinic"],
        vec!["records", "export", "--ndjson", "--profile", "home"],
        vec!["auth", "status", "--profile", "home"],
    ] {
        env.cmd().args(&args).assert().code(2);
    }
}

use predicates::prelude::*;
