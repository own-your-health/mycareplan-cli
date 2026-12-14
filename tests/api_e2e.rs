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
            .env("MYCAREPLAN_TEST_KEYS", "1")
            .env("XDG_CONFIG_HOME", &self.config)
            // A config write takes its lock under HOME.
            .env("HOME", self.config.join("home"))
            .env("MYCAREPLAN_TEST_API_ROOT", &self.mock.root);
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
        .stdout(predicates::str::contains("two-factor").and(predicates::str::contains("\"remedy\"")));
}

/// The run that a code or a refusal stops says what to do, as the commands it
/// stops do.
#[test]
fn what_to_do_is_named_at_once() {
    for refused in [false, true] {
        let w = signed_in();
        w.mock.expire_access();
        w.mock.set(|s| {
            s.refuse_refresh = true;
            s.second_factor = !refused;
            s.password = refused.then_some("another one");
        });
        let remedy = || {
            let out = w.read(&["patients", "list", "--json"]).assert().code(3);
            json_of(&out)["error"]["remedy"].as_str().unwrap().to_string()
        };
        let first = remedy();
        assert!(first.contains("mycareplan auth login --overwrite"), "{first}");
        assert_eq!(first.contains("turn two-factor sign-in off"), !refused, "{first}");
        assert_eq!(remedy(), first);
        assert_eq!(w.mock.password_grants(), 2);
    }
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

/// A run that started with one sign-in never writes over a newer one, which
/// can be another account's, and a profile that was removed and added again
/// gets nothing.
#[test]
fn a_read_never_writes_over_a_newer_sign_in() {
    let w = signed_in();
    let who = ["--profile", "home", "--org", "clinic"];
    let status = || -> Value {
        let out = w.cmd().args(["auth", "status", "--json"]).args(who).assert().success();
        serde_json::from_slice(&out.get_output().stdout).unwrap()
    };
    let read = ["api", "GET", "/api/user/account"];
    let before = status()["signed_in_at"].clone();
    // The password is read from a variable: the commands run while a read waits.
    let mut commands = [w.cmd(), w.cmd()];
    commands[0].args(["auth", "logout"]).args(who);
    commands[1]
        .env("MYCAREPLAN_E2E_PASSWORD", PASSWORD)
        .args([
            "auth",
            "login",
            "--username",
            USERNAME,
            "--from-env",
            "MYCAREPLAN_E2E_PASSWORD",
        ])
        .args(who);
    let (tell, codes) = std::sync::mpsc::channel();
    w.mock.meanwhile(move || {
        // A sign-in is told from another by when it was made, to the second.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        for mut c in commands {
            let _ = tell.send(c.output().unwrap().status.code());
        }
        std::thread::sleep(std::time::Duration::from_millis(1100));
    });
    w.cmd().args(read).args(who).assert().success();
    assert_eq!(codes.iter().collect::<Vec<_>>(), [Some(0), Some(0)]);
    let s = status();
    assert_ne!(s["signed_in_at"], before, "{s}");
    // Its own token was dead by then: it went on with the new sign-in's.
    assert_eq!((w.mock.refresh_grants(), w.mock.password_grants()), (0, 2));

    let mut commands = [w.cmd(), w.cmd()];
    commands[0].args(["profiles", "remove", "home", "--force"]);
    commands[1].args(["profiles", "add", "home"]);
    let (tell, codes) = std::sync::mpsc::channel();
    w.mock.meanwhile(move || {
        for mut c in commands {
            let _ = tell.send(c.output().unwrap().status.code());
        }
    });
    w.cmd().args(read).args(who).assert().success();
    assert_eq!(codes.iter().collect::<Vec<_>>(), [Some(0), Some(0)]);
    assert_eq!(status()["credential_in_keychain"], false);
}

/// A sign-in whose profile was removed meanwhile stores nothing, also when one
/// of its name was added again.
#[test]
fn a_sign_in_stores_nothing_for_a_profile_removed_meanwhile() {
    for added_again in [false, true] {
        let w = Env::new();
        let mut commands = vec![w.cmd()];
        commands[0].args(["profiles", "remove", "home", "--force"]);
        if added_again {
            commands.push(w.cmd());
            commands[1].args(["profiles", "add", "home"]);
        }
        let (tell, codes) = std::sync::mpsc::channel();
        w.mock.meanwhile(move || {
            for mut c in commands {
                let _ = tell.send(c.output().unwrap().status.code());
            }
        });
        w.cmd()
            .args(["auth", "login", "--username", USERNAME, "--stdin"])
            .args(["--profile", "home", "--org", "clinic"])
            .write_stdin(PASSWORD)
            .assert()
            .failure();
        assert!(codes.iter().all(|c| c == Some(0)));
        if !added_again {
            w.cmd().args(["-q", "profiles", "add", "home"]).assert().success();
        }
        let out = w
            .cmd()
            .args(["auth", "status", "--json"])
            .args(["--profile", "home", "--org", "clinic"])
            .assert()
            .success();
        let s: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(s["credential_in_keychain"], false, "{s}");
        let vault = std::fs::read_dir(w.config.join("mycareplan/vault"))
            .into_iter()
            .flatten()
            .flatten();
        assert_eq!(
            vault
                .filter(|f| f.path().extension().is_some_and(|e| e == "pkv"))
                .count(),
            0
        );
    }
}

/// One read, and `auth status` after it: the exit code, `error.reason`, and the
/// status.
fn read_then_status(w: &Env) -> (Option<i32>, Value, Value) {
    let json = |args: &[&str]| {
        let out = w.read(args).output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out.status.code(), v)
    };
    let (code, v) = json(&["patients", "list", "--json"]);
    let (_, status) = json(&["auth", "status", "--json"]);
    (code, v["error"]["reason"].clone(), status)
}

/// A password that MyCarePlan did not take is sent once, whatever runs after
/// it: refused, asked for more than itself, or twice without an answer. Why is
/// in `auth status`. A server error judged nothing, and stops nothing.
#[test]
fn a_password_that_did_not_sign_in_is_sent_once() {
    type Fault = fn(&mut support::State);
    let faults: [(Fault, i32, &str, &str); 7] = [
        (|s| s.password = Some("another one"), 3, "refused", "password_refused"),
        (|s| s.second_factor = true, 3, "needs_person", "password_needs_person"),
        (|s| s.no_answer = true, 5, "outcome_unknown", "password_outcome_unknown"),
        (
            |s| s.password_answer = Some(("400 Bad Request", r#"{"error":"account_disabled"}"#)),
            3,
            "outcome_unknown",
            "password_outcome_unknown",
        ),
        (
            |s| s.password_answer = Some(("403 Forbidden", "")),
            5,
            "outcome_unknown",
            "password_outcome_unknown",
        ),
        (
            |s| s.password_answer = Some(("200 OK", "<html>maintenance</html>")),
            5,
            "outcome_unknown",
            "password_outcome_unknown",
        ),
        (
            |s| s.password_answer = Some(("200 OK", r#"{"token_type":"bearer"}"#)),
            5,
            "outcome_unknown",
            "password_outcome_unknown",
        ),
    ];
    for (fault, code, why, reason) in faults {
        let w = signed_in();
        w.mock.expire_access();
        w.mock.set(|s| s.refuse_refresh = true);
        w.mock.set(fault);
        let (first, said, status) = read_then_status(&w);
        assert_eq!(first, Some(code), "{why}");
        // The try itself says the same as the commands it stops.
        let says = why != "outcome_unknown";
        assert_eq!(said, if says { reason.into() } else { Value::Null });
        assert_eq!(status["authenticated"], false, "{status}");
        assert_eq!(status["password_block"]["reason"], reason, "{status}");
        assert!(status["password_block"].get("password_id").is_none(), "{status}");
        // One without an answer may be tried once more, later.
        assert_eq!(
            status["password_block"].get("again_at").is_some(),
            why == "outcome_unknown"
        );
        for _ in 0..2 {
            let (again, said, _) = read_then_status(&w);
            assert_eq!((again, said), (Some(3), reason.into()));
        }
        let out = w.read(&["patients", "list"]).assert().code(3);
        let said = String::from_utf8_lossy(&out.get_output().stderr).to_string();
        let by_itself = said.contains("not sent again by itself");
        assert_eq!(by_itself, why != "outcome_unknown", "{said}");
        assert_eq!(w.mock.password_grants(), 2, "the sign-in and one try: {why}");

        // A person has it sent once more: not without being asked, and the record
        // stays while nothing judges the password.
        w.mock.set(|s| {
            s.password = None;
            s.second_factor = false;
            s.no_answer = false;
            s.password_answer = None;
            s.sign_in_broken = true;
        });
        w.read(&["auth", "retry"]).assert().code(6);
        assert_eq!(w.mock.password_grants(), 2);
        w.read(&["auth", "retry", "--force"]).assert().code(5);
        assert_eq!(w.mock.password_grants(), 3);
        let (stopped, said, after) = read_then_status(&w);
        assert_eq!((stopped, said), (Some(3), reason.into()));
        assert_eq!(after["password_block"], status["password_block"]);
        assert_eq!(w.mock.password_grants(), 3);

        // The password is what a retry tries: no refresh token answers for it.
        w.mock.set(|s| s.sign_in_broken = false);
        let refreshes = w.mock.refresh_grants();
        let out = w.read(&["auth", "retry", "--force", "--json"]).assert().success();
        let out = json_of(&out);
        assert_eq!((&out["org"], &out["sent"]), (&"clinic".into(), &true.into()));
        assert_eq!((w.mock.refresh_grants(), w.mock.password_grants()), (refreshes, 4));
        let (after, _, status) = read_then_status(&w);
        assert_eq!((after, &status["password_block"]), (Some(0), &Value::Null));
        // Nothing is left to retry, and nothing is sent.
        let grants = w.mock.password_grants();
        let again = w.read(&["auth", "retry", "--force", "--json"]).assert().success();
        let again = json_of(&again);
        assert_eq!((&again["signed_in"], &again["sent"]), (&true.into(), &false.into()));
        assert_eq!(w.mock.password_grants(), grants);
    }

    type Unjudged = (&'static str, &'static str);
    let faults: [(Unjudged, i32); 3] = [
        (("500 Internal Server Error", ""), 5),
        (("429 Too Many Requests", ""), 5),
        (("401 Unauthorized", r#"{"error":"invalid_client"}"#), 3),
    ];
    for (answer, code) in faults {
        let w = signed_in();
        w.mock.expire_access();
        w.mock.set(|s| {
            s.refuse_refresh = true;
            s.password_answer = Some(answer);
        });
        for grants in [2, 3] {
            let (read, _, status) = read_then_status(&w);
            assert_eq!(
                (read, &status["password_block"]),
                (Some(code), &Value::Null),
                "{answer:?}"
            );
            assert_eq!(w.mock.password_grants(), grants);
        }
        // The way on is named where it is the sign-in.
        let out = w.read(&["patients", "list", "--json"]).output().unwrap();
        let said: Value = serde_json::from_slice(&out.stdout).unwrap();
        let remedy = said["error"]["remedy"].as_str().unwrap_or_default();
        assert_eq!(remedy.contains("auth login --overwrite"), code == 3, "{said}");
    }
}

/// The token ends while `path` is read, and the password grant answers a 429.
fn token_ends_at(w: &Env, path: &'static str) {
    let state = w.mock.state.clone();
    w.mock.on_request(path, move || {
        let mut s = state.lock().unwrap();
        s.access = Some("ended".into());
        s.refuse_refresh = true;
        s.password_answer = Some(("429 Too Many Requests", ""));
    });
}

/// The token ends during an export and cannot be renewed, at a list, a thread or
/// a document: the export ends incomplete there (exit 5), nothing after it is
/// asked for, and neither grant is sent again for what was left.
#[test]
fn an_export_that_cannot_renew_ends_incomplete() {
    for path in ["/api/appointments", "/threads/77/messages", "/api/v8/attachment/"] {
        let w = signed_in();
        token_ends_at(&w, path);
        let out = w.read(&["-q", "records", "export", "--ndjson"]).assert().code(5);
        let last = lines(&out).pop().unwrap();
        assert_eq!(last["complete"], false, "{path}: {last}");
        assert_eq!((w.mock.refresh_grants(), w.mock.password_grants()), (1, 2), "{path}");
        let requests = w.mock.requests();
        let at = requests.iter().position(|r| r.contains(path)).unwrap();
        let after = &requests[at + 1..];
        assert!(after.iter().all(|r| r.contains("/oauth/")), "{path}: {after:?}");
    }
}

/// `documents download --all` stops there too, rather than skip every file that
/// is left.
#[test]
fn a_download_that_cannot_renew_stops() {
    let w = signed_in();
    token_ends_at(&w, "/api/v8/attachment/");
    let dir = w.config.join("downloads");
    let to = dir.to_str().unwrap();
    w.read(&["documents", "download", "--all", "-o", to]).assert().code(5);
    let asked = w.mock.requests();
    let asked = asked.iter().filter(|r| r.contains("/api/v8/attachment/"));
    assert_eq!(asked.count(), 1);
    assert_eq!((w.mock.refresh_grants(), w.mock.password_grants()), (1, 2));
}

/// `auth retry` whose sign-in could not be stored is an error: the record is
/// still there and stops the next command.
#[test]
fn a_retry_that_cannot_be_stored_did_not_work() {
    let w = signed_in();
    w.mock.expire_access();
    w.mock.set(|s| {
        s.refuse_refresh = true;
        s.password = Some("another one");
    });
    assert_eq!(read_then_status(&w).0, Some(3));
    w.mock.set(|s| s.password = None);
    let config = w.config.join("mycareplan/config.json");
    let kept = std::fs::read(&config).unwrap();
    let broken = config.clone();
    w.mock.on_request("/oauth/v2/token", move || {
        std::fs::write(&broken, "not a config").unwrap()
    });
    let out = w.read(&["-q", "auth", "retry", "--force"]).assert().failure();
    let said = String::from_utf8_lossy(&out.get_output().stderr).to_string();
    assert!(said.contains("could not be stored"), "{said}");
    std::fs::write(&config, kept).unwrap();
    assert_eq!(read_then_status(&w).0, Some(3));
}

/// Another run renews while this one waits for its answer: this one takes the
/// token that run stored, spends no second refresh token, and leaves the newer
/// pair in the vault.
#[test]
fn two_runs_renew_once() {
    let w = signed_in();
    w.mock.expire_access();
    let mut other = w.read(&["api", "GET", "/api/user/account"]);
    let (tell, code) = std::sync::mpsc::channel();
    w.mock
        .meanwhile(move || tell.send(other.output().unwrap().status.code()).unwrap());
    w.read(&["api", "GET", "/api/user/account"]).assert().success();
    assert_eq!(code.recv().unwrap(), Some(0));
    assert_eq!((w.mock.refresh_grants(), w.mock.password_grants()), (1, 1));
    w.mock.expire_access();
    w.read(&["api", "GET", "/api/user/account"]).assert().success();
    assert_eq!((w.mock.refresh_grants(), w.mock.password_grants()), (2, 1));
}

/// The password changed, and a person stores the new one while a run waits with
/// the old one in hand: the run never sends that.
#[test]
fn a_run_never_sends_a_password_that_was_replaced() {
    let w = signed_in();
    w.mock.expire_access();
    w.mock.set(|s| {
        s.refuse_refresh = true;
        s.password = Some("another one");
    });
    let mut login = w.cmd();
    login.env("MYCAREPLAN_E2E_PASSWORD", "another one").args([
        "auth",
        "login",
        "--overwrite",
        "--username",
        USERNAME,
        "--from-env",
        "MYCAREPLAN_E2E_PASSWORD",
        "--profile",
        "home",
        "--org",
        "clinic",
    ]);
    let (tell, code) = std::sync::mpsc::channel();
    w.mock
        .meanwhile(move || tell.send(login.output().unwrap().status.code()).unwrap());
    let (read, _, status) = read_then_status(&w);
    assert_eq!((code.recv().unwrap(), read), (Some(0), Some(0)));
    assert_eq!(status["password_block"], Value::Null);
    assert_eq!(w.mock.password_grants(), 2, "the two sign-ins of a person");
}

/// A run that signed in again with the password goes on writing its sign-in
/// back: that is now the one it started with. The answer that comes late tells
/// the first write from the last one.
#[test]
fn a_run_that_signed_in_again_keeps_its_later_reads_too() {
    let w = signed_in();
    let who = ["--profile", "home", "--org", "clinic"];
    // The new sign-in is in another second than the first one, which tells them apart.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    w.mock.expire_access();
    w.mock.set(|s| s.refuse_refresh = true);
    let late = std::time::Duration::from_secs(3);
    w.mock.state.lock().unwrap().slow = Some(("/api/messaging/threads", late));
    let mut export = w.cmd();
    export.args(["-q", "records", "export", "--ndjson"]).args(who);
    export.assert().success();
    let out = w.cmd().args(["auth", "status", "--json"]).args(who).assert().success();
    let s: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    let at = |key: &str| secs(s[key].as_str().unwrap());
    assert!(at("used_at") >= at("signed_in_at") + 2, "{s}");
}

/// An RFC 3339 time in UTC as seconds into its month.
fn secs(t: &str) -> u64 {
    let of = |i: usize| t[i..i + 2].parse::<u64>().unwrap();
    of(8) * 86_400 + of(11) * 3600 + of(14) * 60 + of(17)
}

/// A read whose sign-in could not be put back went through all the same: its
/// output and exit 0, with a warning.
#[test]
fn a_read_whose_sign_in_cannot_be_kept_succeeds_with_a_warning() {
    let w = signed_in();
    let read = |quiet: &[&str]| {
        let args = [
            "api",
            "GET",
            "/api/user/account",
            "--profile",
            "home",
            "--org",
            "clinic",
        ];
        let out = w.cmd().args(args).args(quiet).assert().success().get_output().clone();
        (out.stdout, String::from_utf8(out.stderr).unwrap())
    };
    let (normal, said) = read(&[]);
    assert!(!said.contains("warning"), "{said}");
    let config = w.config.join("mycareplan/config.json");
    let kept = std::fs::read(&config).unwrap();
    for (quiet, warnings) in [(&[][..], 1), (&["-q"], 0)] {
        let broken = config.clone();
        w.mock
            .meanwhile(move || std::fs::write(&broken, "not a config").unwrap());
        let (out, said) = read(quiet);
        assert_eq!(out, normal);
        let said = said.matches("the sign-in's changes were not stored").count();
        assert_eq!(said, warnings, "{quiet:?}");
        std::fs::write(&config, &kept).unwrap();
        assert_eq!(read(&[]).0, normal);
    }
}

/// What v0.2.0 stored (`fixtures/written-by-v0.2.0.json`) is there with no
/// sign-in and no new key. A rename moves none of it, and the config keeps the
/// shape v0.2.0 reads until then.
#[test]
fn what_an_earlier_release_stored_works_without_a_new_sign_in() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let w = Env::new();
    let old: Value = serde_json::from_str(include_str!("fixtures/written-by-v0.2.0.json")).unwrap();
    let dir = w.config.join("mycareplan");
    let vault = dir.join("vault");
    std::fs::write(dir.join("config.json"), old["config"].to_string()).unwrap();
    std::fs::create_dir_all(vault.join("test-keys")).unwrap();
    std::fs::write(vault.join("test-keys/vault-key"), old["vault_key"].as_str().unwrap()).unwrap();
    for (file, sealed) in old["vault"].as_object().unwrap() {
        let bytes = STANDARD.decode(sealed.as_str().unwrap()).unwrap();
        std::fs::write(vault.join(file), bytes).unwrap();
    }
    let files = || {
        let all = std::fs::read_dir(&vault).unwrap();
        let mut all: Vec<_> = all.map(|f| f.unwrap().path()).filter(|p| p.is_file()).collect();
        all.retain(|p| p.extension().is_some_and(|e| e == "pkv"));
        all.sort();
        all
    };
    let before = files();
    assert_eq!(before.len(), 2);
    let status = |profile: &str| -> Value {
        let args = ["auth", "status", "--json", "--profile", profile, "--org", "clinic"];
        let out = w.cmd().args(args).assert().success();
        serde_json::from_slice(&out.get_output().stdout).unwrap()
    };
    let was = status("adult1");
    assert_eq!(was["authenticated"], true, "{was}");
    let raw = || std::fs::read_to_string(dir.join("config.json")).unwrap();
    assert!(!raw().contains("storage_name"), "{}", raw());
    w.cmd()
        .args(["-q", "profiles", "rename", "adult1", "home"])
        .assert()
        .success();
    assert_eq!(status("home")["signed_in_at"], was["signed_in_at"]);
    assert_eq!(files(), before);
    w.cmd().args(["-q", "profiles", "add", "adult1"]).assert().success();
    assert_eq!(status("adult1")["authenticated"], false);
}
