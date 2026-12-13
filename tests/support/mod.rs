//! MyCarePlan's API and web app on 127.0.0.1, answering as docs/api.md
//! records: the sign-in page and script that hold the OAuth client, the
//! token endpoint (password and refresh grants under HTTP Basic), and reads
//! under `/api/` that only a current access token reaches. Synthetic
//! throughout (tests/fixtures/README.md).

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine;

pub const USERNAME: &str = "alex-example";
pub const PASSWORD: &str = "synthetic pass 1";
pub const CLIENT_ID: &str = "1_synthetictestclient";
pub const CLIENT_SECRET: &str = "synthetictestsecret";
pub const USER_ID: &str = "1001";
pub const PDF: &[u8] = b"%PDF-1.4\n% synthetic test document\n%%EOF\n";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// What happens while a request is being answered.
pub type Change = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub struct State {
    /// Tokens issued so far; the current pair is the last.
    pub issued: usize,
    pub access: Option<String>,
    pub refresh: Option<String>,
    pub password_grants: usize,
    pub refresh_grants: usize,
    /// Every request line, in order.
    pub requests: Vec<String>,
    pub meanwhile: Option<Change>,
    pub on_request: Option<(&'static str, Change)>,
    /// Requests whose path holds the first are answered this much later.
    pub slow: Option<(&'static str, std::time::Duration)>,
    /// Every request's Authorization header, in order (`-` for none).
    pub auth_headers: Vec<String>,
    /// Refuse every refresh token.
    pub refuse_refresh: bool,
    /// Answer password grants with an `auth_code` (two-factor sign-in).
    pub second_factor: bool,
    /// One document's file answers 500.
    pub broken_file: bool,
    /// The account's password now, when it is not [`PASSWORD`].
    pub password: Option<&'static str>,
    /// The next password grants get no answer: the connection closes.
    pub no_answer: bool,
    /// What every password grant answers instead: a status line and a body.
    pub password_answer: Option<(&'static str, &'static str)>,
    /// Every password grant fails with a server error.
    pub sign_in_broken: bool,
    /// Thread 77's messages come in a shape mycareplan does not know.
    pub odd_messages: bool,
    /// The threads answer holds a thread with no id.
    pub idless_thread: bool,
    /// The threads answer comes in a shape mycareplan does not know.
    pub odd_threads: bool,
    /// Grant tokens that last this many seconds.
    pub expires_in: u64,
}

pub struct Mock {
    pub root: String,
    pub state: Arc<Mutex<State>>,
}

impl Mock {
    pub fn start() -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State {
            expires_in: 3600,
            ..State::default()
        }));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let shared = shared.clone();
                std::thread::spawn(move || handle(stream, &shared));
            }
        });
        Mock {
            root: format!("http://127.0.0.1:{port}"),
            state,
        }
    }

    /// End the access token, as the API does after its hour.
    pub fn expire_access(&self) {
        self.state.lock().unwrap().access = None;
    }

    pub fn set(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.state.lock().unwrap());
    }

    pub fn password_grants(&self) -> usize {
        self.state.lock().unwrap().password_grants
    }

    pub fn refresh_grants(&self) -> usize {
        self.state.lock().unwrap().refresh_grants
    }

    /// What another mycareplan does while the next request is being answered. It runs
    /// on the mock's thread, where a failed assertion fails no test: send what it
    /// found back.
    pub fn meanwhile(&self, change: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().meanwhile = Some(Box::new(change));
    }

    /// [`meanwhile`](Self::meanwhile) for the next request to `path`.
    pub fn on_request(&self, path: &'static str, change: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().on_request = Some((path, Box::new(change)));
    }

    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn auth_headers(&self) -> Vec<String> {
        self.state.lock().unwrap().auth_headers.clone()
    }
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn form(&self, name: &str) -> Option<String> {
        self.body.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == name).then(|| decode(v))
        })
    }

    fn route(&self) -> &str {
        self.path.split('?').next().unwrap_or(&self.path)
    }

    fn query(&self) -> &str {
        self.path.split_once('?').map(|(_, q)| q).unwrap_or("")
    }
}

fn decode(v: &str) -> String {
    let v = v.replace('+', " ");
    let mut out = Vec::new();
    let b = v.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(x) = v.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).ok()?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let len = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn json(stream: &mut TcpStream, status: &str, body: &str) {
    respond(stream, status, "application/json", body.as_bytes());
}

fn api_error(stream: &mut TcpStream, status: &str) {
    json(
        stream,
        status,
        r#"{"code":0,"message":"error","errors":[{"title":"error","status":0,"detail":"synthetic"}]}"#,
    );
}

fn grant(state: &mut State) -> String {
    state.issued += 1;
    let access = format!("access-{}", state.issued);
    let refresh = format!("refresh-{}", state.issued);
    state.access = Some(access.clone());
    state.refresh = Some(refresh.clone());
    format!(
        r#"{{"access_token":"{access}","expires_in":{},"token_type":"bearer","scope":"user","refresh_token":"{refresh}"}}"#,
        state.expires_in
    )
}

fn handle(mut stream: TcpStream, shared: &Mutex<State>) {
    let Some(req) = read_request(&mut stream) else { return };
    let meanwhile = shared.lock().unwrap().meanwhile.take();
    if let Some(change) = meanwhile {
        change();
    }
    let due = {
        let mut s = shared.lock().unwrap();
        s.on_request.take_if(|(path, _)| req.path.contains(*path))
    };
    if let Some((_, change)) = due {
        change();
    }
    let slow = shared.lock().unwrap().slow;
    if let Some((_, by)) = slow.filter(|(path, _)| req.path.contains(path)) {
        std::thread::sleep(by);
    }
    let mut state = shared.lock().unwrap();
    state.requests.push(format!("{} {}", req.method, req.path));
    state
        .auth_headers
        .push(req.header("authorization").unwrap_or("-").to_string());
    match (req.method.as_str(), req.route()) {
        ("GET", "/login") => respond(&mut stream, "200 OK", "text/html", fixture("web/login.html").as_bytes()),
        ("GET", "/main.test0001.js") => respond(
            &mut stream,
            "200 OK",
            "application/javascript",
            fixture("web/main.test0001.js").as_bytes(),
        ),
        ("POST", "/oauth/v2/token") => {
            let basic = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
            );
            if req.header("authorization") != Some(basic.as_str())
                || !req
                    .header("content-type")
                    .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"))
            {
                return json(&mut stream, "401 Unauthorized", r#"{"error":"invalid_client"}"#);
            }
            match req.form("grant_type").as_deref() {
                Some("password") => {
                    state.password_grants += 1;
                    if state.no_answer {
                        return;
                    }
                    if let Some((status, body)) = state.password_answer {
                        return json(&mut stream, status, body);
                    }
                    if state.sign_in_broken {
                        return api_error(&mut stream, "500 Internal Server Error");
                    }
                    if req.form("username").as_deref() != Some(USERNAME)
                        || req.form("password").as_deref() != Some(state.password.unwrap_or(PASSWORD))
                    {
                        return json(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"error":"invalid_grant","error_description":"Invalid username and password combination"}"#,
                        );
                    }
                    if state.second_factor {
                        return json(&mut stream, "200 OK", r#"{"auth_code":"synthetic-code"}"#);
                    }
                    let body = grant(&mut state);
                    json(&mut stream, "200 OK", &body)
                }
                Some("refresh_token") => {
                    state.refresh_grants += 1;
                    if state.refuse_refresh || req.form("refresh_token") != state.refresh {
                        return json(&mut stream, "400 Bad Request", r#"{"error":"invalid_grant"}"#);
                    }
                    let body = grant(&mut state);
                    json(&mut stream, "200 OK", &body)
                }
                _ => json(&mut stream, "400 Bad Request", r#"{"error":"unsupported_grant_type"}"#),
            }
        }
        ("GET", route) if route.starts_with("/api/") => {
            let bearer = state.access.as_ref().map(|a| format!("Bearer {a}"));
            if bearer.is_none() || req.header("authorization") != bearer.as_deref() {
                return json(&mut stream, "401 Unauthorized", r#"{"error":"invalid_token"}"#);
            }
            let uid = USER_ID;
            let body = match route {
                "/api/user/account" => fixture("api/account.json"),
                "/api/current-user-clinics" => fixture("api/clinics.json"),
                "/api/appointments" => fixture("api/appointments.json"),
                "/api/messaging/threads" if state.odd_threads => r#"{"unexpected":true}"#.to_string(),
                "/api/messaging/threads" if state.idless_thread => r#"[{"title":"Example"}]"#.to_string(),
                "/api/messaging/threads" => fixture("api/threads.json"),
                "/api/messaging/threads/77/messages" if state.odd_messages => r#"{"unexpected":true}"#.to_string(),
                "/api/messaging/threads/77/messages" => fixture("api/messages.json"),
                "/api/chart-vitals" => fixture("api/chart-vitals.json"),
                r if r == format!("/api/vitals/users/{uid}/values/table") => {
                    let q = req.query();
                    let ok = q.contains("vitalStringIdList%5B%5D=weight")
                        && q.contains("startDate=")
                        && q.contains("finishDate=")
                        && q.contains("limit=100");
                    if !ok {
                        return json(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"errors":["This value should not be blank."]}"#,
                        );
                    }
                    fixture("api/vitals-table.json")
                }
                r if r == format!("/api/users/{uid}/documents/signed") => fixture("api/signed.json"),
                r if r == format!("/api/attachment/users/{uid}/documents/clinics/42") => {
                    fixture("api/practice-documents.json")
                }
                "/api/v8/attachment/a0002" if state.broken_file => {
                    return api_error(&mut stream, "500 Internal Server Error")
                }
                r if r.starts_with("/api/v8/attachment/a000") => {
                    return respond(&mut stream, "200 OK", "application/pdf", PDF)
                }
                _ => return api_error(&mut stream, "404 Not Found"),
            };
            json(&mut stream, "200 OK", &body)
        }
        _ => api_error(&mut stream, "404 Not Found"),
    }
}
