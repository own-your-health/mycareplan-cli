//! The patient's records on MyCarePlan, read as the app reads them
//! (docs/api.md, "Reading"):
//!
//! - **sections**: each list the app shows (appointments, vitals, the
//!   signed documents, each practice's documents) kept whole as the API
//!   answers it, a JSON `DocumentReference` with its `Binary`, and the
//!   message threads as a plain-text transcript;
//! - **records** mapped from the lists (`crate::mapping`): each past
//!   appointment an `Encounter`, each known vital an `Observation`;
//! - **files**: each document with a file (a PDF the patient signed), as a
//!   `DocumentReference` with the file as its `Binary`.
//!
//! All of it is health-records/v1, method `portal`.

use std::io::Write;

use base64::Engine;
use pk_cli_core::CliError;
use pk_med_records::dto::{kind, method, relationship};
use pk_med_records::{Finished, Header, Organization, PatientContext, RawResource, RecordsWriter, Skip, Source};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::Reader;
use crate::cli::BIN;
use crate::orgs::Org;

pub const ACCOUNT: &str = "/api/user/account";
pub const CLINICS: &str = "/api/current-user-clinics";
pub const APPOINTMENTS: &str = "/api/appointments";
pub const THREADS: &str = "/api/messaging/threads";

/// Messages asked for per page of a thread, and pages read at most.
const PAGE: u32 = 100;
const MAX_PAGES: u32 = 50;
/// Rows of the vitals table per page: the API takes 1 to 100.
const VITALS_PAGE: u32 = 100;

/// `meta.source` and `meta.tag` on every resource mycareplan maps
/// (health-records/v1 §1.4).
pub const META_SOURCE: &str = "mycareplan:api";
pub const TAG_SYSTEM: &str = "https://github.com/own-your-health/mycareplan-cli/fhir/tag";
pub const TAG_MAPPED: &str = "mapped-from-patient-app";
/// A section's or document's id on MyCarePlan, as the DocumentReference's
/// identifier.
pub const ID_SYSTEM: &str = "https://github.com/own-your-health/mycareplan-cli/fhir/id";

pub const SECTION_CATEGORY: &str = "app data";
pub const DOC_CATEGORY: &str = "signed document";

// ------------------------------------------------------------ the account

/// The signed-in account: its user id and the practices it is connected to.
pub struct Account {
    pub user_id: String,
    pub clinics: Vec<Clinic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clinic {
    pub id: String,
    pub name: Option<String>,
}

/// A JSON id, a number or a string, as text.
pub fn id_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The first of `keys` an object has as a non-empty string or number.
fn field<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| v.get(*k).filter(|x| id_of(x).is_some()))
}

/// The list an answer carries: the answer itself, or its `content`,
/// `data`, `items`, `list` or `results`.
pub fn list_in(v: &Value) -> Option<&Vec<Value>> {
    v.as_array().or_else(|| {
        ["content", "data", "items", "list", "results", "messageList"]
            .iter()
            .find_map(|k| v.get(*k).and_then(Value::as_array))
    })
}

pub fn user_id(account: &Value) -> Result<String, CliError> {
    let v = account.get("user").filter(|u| u.is_object()).unwrap_or(account);
    field(v, &["id", "userId"]).and_then(id_of).ok_or_else(|| {
        CliError::Upstream("the account's answer names no user id".into()).with_remedy("docs/api.md, \"Reading\"")
    })
}

pub fn clinics(answer: &Value) -> Result<Vec<Clinic>, CliError> {
    let list = list_in(answer).ok_or_else(|| {
        CliError::Upstream("the practices' answer is not a list".into()).with_remedy("docs/api.md, \"Reading\"")
    })?;
    list.iter()
        .map(|c| {
            let id = field(c, &["id", "clinicId"]).and_then(id_of).ok_or_else(|| {
                CliError::Upstream("a practice in the list has no id".into()).with_remedy("docs/api.md, \"Reading\"")
            })?;
            let name = ["title", "name", "clinicName"]
                .iter()
                .find_map(|k| c.get(*k).and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Ok(Clinic { id, name })
        })
        .collect()
}

pub fn account(reader: &mut Reader) -> Result<Account, CliError> {
    let user_id = user_id(&reader.get_json(ACCOUNT)?)?;
    let clinics = clinics(&reader.get_json(CLINICS)?)?;
    Ok(Account { user_id, clinics })
}

/// The patient's id in the stream: a digest of the API and the account's
/// user id, so the user id itself is never a file name or an index key.
pub fn patient_id(api_root: &str, user_id: &str) -> String {
    let mut h = Sha256::new();
    for part in [api_root, user_id] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("m{}", &hex[..24])
}

// ------------------------------------------------------------- sections

/// One list the app shows, read whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The DocumentReference's id.
    pub id: String,
    pub title: String,
    pub path: String,
}

impl Section {
    /// The section's file: the message threads are a transcript, the rest
    /// the API's JSON.
    pub fn content_type(&self) -> &'static str {
        if self.id == "message-threads" {
            "text/plain"
        } else {
            "application/json"
        }
    }

    pub fn ext(&self) -> &'static str {
        if self.id == "message-threads" {
            "txt"
        } else {
            "json"
        }
    }
}

/// A section as read: its file, the API's answer behind it, and the
/// threads that would not read (message threads only).
pub struct SectionBody {
    pub answer: Value,
    pub bytes: Vec<u8>,
    pub unreadable_threads: Vec<CliError>,
}

/// Read one section. A thread that will not read is left out of the
/// transcript and named in `unreadable_threads`; a refused sign-in, or
/// one that cannot be renewed, is an error.
pub fn read_section(reader: &mut Reader, s: &Section, pulled_at: &str) -> Result<SectionBody, CliError> {
    let ser = |v: &Value| serde_json::to_vec_pretty(v).map_err(|e| CliError::Other(format!("serializing: {e}")));
    match s.id.as_str() {
        "vitals" => {
            let answer = vitals(reader, &s.path)?;
            Ok(SectionBody {
                bytes: ser(&answer)?,
                answer,
                unreadable_threads: Vec::new(),
            })
        }
        "message-threads" => {
            let threads = reader.get_json(&s.path)?;
            let listed = list_in(&threads).map(Vec::len).ok_or_else(|| {
                CliError::Upstream("the threads answer is not a list mycareplan knows".into())
                    .with_remedy("docs/api.md, \"Reading\"")
            })?;
            if thread_ids(&threads).len() < listed {
                return Err(
                    CliError::Upstream("a thread in the threads answer has no id mycareplan knows".into())
                        .with_remedy("docs/api.md, \"Reading\""),
                );
            }
            let mut pages = Vec::new();
            let mut unreadable = Vec::new();
            for tid in thread_ids(&threads) {
                match thread_messages(reader, &tid) {
                    Ok(m) => pages.push((tid, m)),
                    Err(e) if reader.over(&e) => return Err(e),
                    Err(e) => unreadable.push(e),
                }
            }
            let text = crate::mapping::transcript(&threads, &pages, unreadable.len(), pulled_at);
            Ok(SectionBody {
                answer: threads,
                bytes: text.into_bytes(),
                unreadable_threads: unreadable,
            })
        }
        _ => {
            let answer = reader.get_json(&s.path)?;
            Ok(SectionBody {
                bytes: ser(&answer)?,
                answer,
                unreadable_threads: Vec::new(),
            })
        }
    }
}

/// The sections of an account, in the order they are read. A thread's
/// messages are read after the threads, from their ids, and the vitals
/// table is asked for every vital the app charts.
pub fn sections(account: &Account) -> Vec<Section> {
    let uid = &account.user_id;
    let mut out = vec![
        Section {
            id: "appointments".into(),
            title: "Appointments".into(),
            path: APPOINTMENTS.into(),
        },
        Section {
            id: "message-threads".into(),
            title: "Messages".into(),
            path: THREADS.into(),
        },
        Section {
            id: "vitals".into(),
            title: "Vitals".into(),
            path: format!("/api/vitals/users/{uid}/values/table"),
        },
        Section {
            id: "signed-documents".into(),
            title: "Signed documents".into(),
            path: format!("/api/users/{uid}/documents/signed"),
        },
    ];
    for c in &account.clinics {
        out.push(Section {
            id: format!("documents-{}", fhir_id_part(&c.id)),
            title: format!("Documents ({})", c.name.as_deref().unwrap_or("a practice")),
            path: format!("/api/attachment/users/{uid}/documents/clinics/{}", c.id),
        });
    }
    out
}

/// `s` as part of a FHIR id: letters, digits, `-` and `.`; anything else,
/// or a long one, becomes a digest.
pub fn fhir_id_part(s: &str) -> String {
    if !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
        s.to_string()
    } else {
        let hex: String = Sha256::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        hex[..16].to_string()
    }
}

/// A thread's messages: every page as the API answers it, newest first as
/// the app asks.
pub fn thread_messages(reader: &mut Reader, thread_id: &str) -> Result<Value, CliError> {
    let mut all = Vec::new();
    for page in 1..=MAX_PAGES {
        let v = reader.get_json(&format!(
            "/api/messaging/threads/{thread_id}/messages?count={PAGE}&dir=desc&order=createdAt&page={page}"
        ))?;
        let n = list_in(&v)
            .ok_or_else(|| {
                CliError::Upstream("a message page holds no list mycareplan knows".into())
                    .with_remedy("docs/api.md, \"Reading\"")
            })?
            .len();
        all.push(v);
        if n < PAGE as usize {
            return Ok(Value::Array(all));
        }
    }
    Err(CliError::Upstream(format!(
        "a message thread runs past {MAX_PAGES} pages of {PAGE}"
    )))
}

/// The vitals table for every vital the app charts, every page: the API
/// asks for the vitals by id, a span of date-times, and pages of 100.
pub fn vitals(reader: &mut Reader, table: &str) -> Result<Value, CliError> {
    let charted = reader.get_json("/api/chart-vitals")?;
    let ids: Vec<String> = list_in(&charted)
        .map(|l| {
            l.iter()
                .filter_map(|v| v.get("stringId").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if ids.is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let end = crate::time::rfc3339(crate::time::now() + 86_400);
    let mut q: Vec<String> = ids
        .iter()
        .map(|i| format!("vitalStringIdList%5B%5D={}", crate::api::form_encode(i)))
        .collect();
    q.push("startDate=1900-01-01T00%3A00%3A00Z".into());
    q.push(format!("finishDate={}", crate::api::form_encode(&end)));
    q.push(format!("limit={VITALS_PAGE}"));
    let mut all = Vec::new();
    for page in 0..MAX_PAGES {
        let v = reader.get_json(&format!("{table}?{}&offset={}", q.join("&"), page * VITALS_PAGE))?;
        let rows = list_in(&v).cloned().unwrap_or_default();
        let n = rows.len();
        all.extend(rows);
        if n < VITALS_PAGE as usize {
            return Ok(Value::Array(all));
        }
    }
    Err(CliError::Upstream(format!(
        "the vitals table runs past {MAX_PAGES} pages"
    )))
}

/// The ids of the threads in the threads' answer.
pub fn thread_ids(threads: &Value) -> Vec<String> {
    list_in(threads)
        .map(|l| {
            l.iter()
                .filter_map(|t| field(t, &["id", "threadId"]).and_then(id_of))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------- files

/// A signed document with a file to fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDoc {
    pub id: String,
    pub name: String,
    /// The day it was signed, YYYY-MM-DD.
    pub date: Option<String>,
    /// Its file's link: a path on the API (`/api/v8/attachment/...`).
    pub link: String,
}

impl SignedDoc {
    pub fn fhir_id(&self) -> String {
        format!("doc-{}", fhir_id_part(&self.id))
    }
}

fn text<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn doc_of(item: &Value, name: Option<&str>) -> Option<SignedDoc> {
    if item.get("hasAttachment") == Some(&Value::Bool(false)) {
        return None;
    }
    let link = text(item, &["href", "url"])?.to_string();
    let id = field(item, &["attachmentId", "id"]).and_then(id_of)?;
    let name = name
        .or_else(|| text(item, &["title", "fileName", "name"]))
        .map(document_title)
        .unwrap_or_else(|| "Signed document".into());
    let date = text(item, &["signedAt", "createdAt"]).and_then(day_of);
    Some(SignedDoc { id, name, date, link })
}

/// `example_intake_form` as "Example intake form"; a title
/// already in words stays as it is.
pub fn document_title(s: &str) -> String {
    if s.contains(' ') || !s.contains('_') {
        return s.to_string();
    }
    let words = s.replace('_', " ");
    let mut c = words.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

/// The documents with a file, from a practice's documents list (each item
/// one file) and the signed-documents list (groups, each with its items),
/// one per file link.
pub fn signed_docs(lists: &[&Value]) -> Vec<SignedDoc> {
    let mut out: Vec<SignedDoc> = Vec::new();
    for answer in lists {
        for entry in list_in(answer).into_iter().flatten() {
            let found: Vec<SignedDoc> = match entry.get("items").and_then(Value::as_array) {
                Some(items) => items
                    .iter()
                    .filter_map(|i| doc_of(i, text(entry, &["title"])))
                    .collect(),
                None => doc_of(entry, text(entry, &["type"])).into_iter().collect(),
            };
            for d in found {
                if !out.iter().any(|o| o.link == d.link) {
                    out.push(d);
                }
            }
        }
    }
    out
}

/// The day of an ISO date or date-time.
pub fn day_of(s: &str) -> Option<String> {
    let d = s.get(..10)?;
    pk_cli_core::dates::parse_iso(d).ok().map(|_| d.to_string())
}

/// A document's file: GET on the API with the token when the link is a path
/// or a URL on the API; anything else is not fetched (docs/api.md, "Traps").
pub fn fetch_file(reader: &mut Reader, doc: &SignedDoc) -> Result<(Vec<u8>, String), CliError> {
    if !(doc.link.starts_with('/') || reader.client().owns(&doc.link)) {
        return Err(CliError::Upstream(
            "the document's link is off the API; not followed".into(),
        ));
    }
    let a = reader.get(&doc.link)?;
    if !(200..300).contains(&a.status) {
        return Err(CliError::Upstream(format!(
            "the API answered {} for a document's file",
            a.status
        )));
    }
    let ct = content_type(a.content_type.as_deref(), &a.body);
    if ct == "application/json" || ct.starts_with("text/html") {
        return Err(CliError::Upstream(format!(
            "a document's file came back as {ct}, not a file"
        )));
    }
    Ok((a.body, ct))
}

/// A file's type: its bytes first, then the answer's header.
pub fn content_type(header: Option<&str>, bytes: &[u8]) -> String {
    let sniffed = if bytes.starts_with(b"%PDF-") {
        Some("application/pdf")
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        Some("image/jpeg")
    } else {
        None
    };
    sniffed
        .map(str::to_string)
        .or_else(|| {
            header
                .and_then(|h| h.split(';').next())
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty() && h != "application/octet-stream")
        })
        .unwrap_or_else(|| "application/octet-stream".into())
}

// ------------------------------------------------------------ FHIR

pub fn organization_id(org_name: &str) -> String {
    format!("mycareplan-{org_name}")
}

pub fn organization(org_name: &str, org: &Org, clinics: &[Clinic]) -> Organization {
    let names: Vec<&str> = clinics.iter().filter_map(|c| c.name.as_deref()).collect();
    Organization {
        id: organization_id(org_name),
        name: if names.len() == 1 {
            names[0].to_string()
        } else {
            org_name.to_string()
        },
        fhir_base: org.api.as_str().to_string(),
        vendor: Some("qure4u".into()),
        location: None,
        aliases: Vec::new(),
    }
}

pub fn meta(last_updated: &str) -> Value {
    json!({
        "lastUpdated": last_updated,
        "source": META_SOURCE,
        "tag": [{"system": TAG_SYSTEM, "code": TAG_MAPPED, "display": "Mapped by mycareplan from Qure4u's MyCarePlan app"}],
    })
}

pub fn day_instant(day: &str) -> String {
    format!("{day}T00:00:00Z")
}

pub fn organization_resource(o: &Organization, pulled_at: &str) -> Value {
    json!({
        "resourceType": "Organization",
        "id": o.id,
        "meta": meta(pulled_at),
        "name": o.name,
        "telecom": [{"system": "url", "value": o.fhir_base}],
    })
}

pub fn context(patient_id: &str, org_id: &str) -> PatientContext {
    PatientContext {
        id: patient_id.to_string(),
        organization: org_id.to_string(),
        label: None,
        relationship: Some(relationship::SELF.into()),
        kind: Some(kind::PATIENT.into()),
        member_role: None,
        fhir_user: Some(format!("Patient/{patient_id}")),
        name: None,
        session: None,
    }
}

pub fn patient_resource(patient_id: &str, org_id: &str, pulled_at: &str) -> Value {
    json!({
        "resourceType": "Patient",
        "id": patient_id,
        "meta": meta(pulled_at),
        "managingOrganization": {"reference": format!("Organization/{org_id}")},
    })
}

pub fn binary(id: &str, content_type: &str, bytes: &[u8], last_updated: &str) -> Value {
    json!({
        "resourceType": "Binary",
        "id": id,
        "meta": meta(last_updated),
        "contentType": content_type,
        "data": base64::engine::general_purpose::STANDARD.encode(bytes),
    })
}

/// A section's DocumentReference: the API's answer, current as of the pull.
pub fn section_reference(s: &Section, patient_id: &str, org_id: &str, size: usize, pulled_at: &str) -> Value {
    json!({
        "resourceType": "DocumentReference",
        "id": s.id,
        "meta": meta(pulled_at),
        "identifier": [{"system": ID_SYSTEM, "value": format!("section:{}", s.id)}],
        "status": "current",
        "type": {"text": s.title},
        "category": [{"text": SECTION_CATEGORY}],
        "subject": {"reference": format!("Patient/{patient_id}")},
        "custodian": {"reference": format!("Organization/{org_id}")},
        "date": pulled_at,
        "description": format!("{} as the MyCarePlan app shows them", s.title),
        "content": [{"attachment": {
            "contentType": s.content_type(),
            "url": format!("Binary/{}", s.id),
            "size": size,
            "title": s.title,
        }}],
    })
}

/// A signed document's DocumentReference.
pub fn document_reference(
    d: &SignedDoc,
    patient_id: &str,
    org_id: &str,
    content_type: &str,
    size: usize,
    pulled_at: &str,
) -> Value {
    let id = d.fhir_id();
    let mut r = json!({
        "resourceType": "DocumentReference",
        "id": id,
        "meta": meta(&d.date.as_deref().map(day_instant).unwrap_or_else(|| pulled_at.to_string())),
        "identifier": [{"system": ID_SYSTEM, "value": format!("document:{}", d.id)}],
        "status": "current",
        "type": {"text": d.name},
        "category": [{"text": DOC_CATEGORY}],
        "subject": {"reference": format!("Patient/{patient_id}")},
        "custodian": {"reference": format!("Organization/{org_id}")},
        "description": d.name,
        "content": [{"attachment": {
            "contentType": content_type,
            "url": format!("Binary/{id}"),
            "size": size,
            "title": d.name,
        }}],
    });
    if let Some(day) = &d.date {
        r["date"] = json!(day_instant(day));
        r["content"][0]["attachment"]["creation"] = json!(day);
    }
    r
}

// ------------------------------------------------------------ export

pub fn header(org: &Organization, patient_id: &str, since: Option<&str>, pulled_at: &str) -> Header {
    let mut h = Header::new(
        Source::new(BIN, env!("CARGO_PKG_VERSION")),
        org.clone(),
        context(patient_id, &org.id),
        pulled_at,
    );
    h.method = Some(method::PORTAL.into());
    if let Some(s) = since {
        h.since = Some(s.into());
        // The sections are each list as of today, so they are always
        // written; --since bounds the signed documents' files, the
        // Encounters and the Observations.
        h.since_unbounded = vec![
            "Organization".into(),
            "Patient".into(),
            "DocumentReference".into(),
            "Binary".into(),
        ];
    }
    h
}

/// `records export`: the stream on `out`. The account is read before the
/// header; once the header is out, a failure ends the stream with an
/// incomplete trailer, and a section or file that cannot be read is a skip.
pub fn export<W: Write>(
    reader: &mut Reader,
    org_name: &str,
    org: &Org,
    patient: Option<&str>,
    since: Option<&str>,
    out: W,
) -> Result<Finished, CliError> {
    let acct = account(reader)?;
    let pid = patient_id(org.api.as_str(), &acct.user_id);
    if let Some(given) = patient.map(str::trim).filter(|p| !p.is_empty()) {
        if given != pid {
            return Err(CliError::NotFound(
                "`--patient` is not this login's patient: a MyCarePlan login is one patient".into(),
            )
            .with_remedy(format!(
                "`{BIN} patients list --profile <NAME> --org <PRACTICE>` shows its id"
            )));
        }
    }
    let pulled_at = crate::time::now_rfc3339();
    let o = organization(org_name, org, &acct.clinics);
    let mut w = RecordsWriter::start(out, &header(&o, &pid, since, &pulled_at))?;
    let result = (|| -> Result<(), CliError> {
        w.resource(&RawResource::from_value(&organization_resource(&o, &pulled_at))?)?;
        w.resource(&RawResource::from_value(&patient_resource(&pid, &o.id, &pulled_at))?)?;
        let mut lists = Vec::new();
        let now = i64::try_from(crate::time::now()).unwrap_or(i64::MAX);
        let after = |at: Option<&str>| match (since, at) {
            (Some(s), Some(at)) => at.get(..10).is_some_and(|day| day >= s),
            _ => true,
        };
        for s in sections(&acct) {
            let body = match read_section(reader, &s, &pulled_at) {
                Ok(b) => b,
                Err(e) if reader.over(&e) => return Err(e),
                Err(e) => {
                    w.skip(Skip::resource(
                        "DocumentReference",
                        s.id.clone(),
                        "section_unreadable",
                        e.message(),
                    ));
                    continue;
                }
            };
            for e in &body.unreadable_threads {
                w.skip(Skip::resource(
                    "DocumentReference",
                    s.id.clone(),
                    "thread_unreadable",
                    e.message(),
                ));
            }
            let mapped = match s.id.as_str() {
                "appointments" => crate::mapping::encounters(&body.answer, now, &pid, &o.id, &meta(&pulled_at)),
                "vitals" => crate::mapping::observations(&body.answer, &pid, &meta(&pulled_at)),
                _ => Vec::new(),
            };
            for r in mapped {
                let at = r["period"]["start"]
                    .as_str()
                    .or_else(|| r["effectiveDateTime"].as_str());
                if after(at) {
                    w.resource(&RawResource::from_value(&r)?)?;
                }
            }
            if s.id == "signed-documents" || s.id.starts_with("documents-") {
                lists.push(body.answer);
            }
            w.resource(&RawResource::from_value(&section_reference(
                &s,
                &pid,
                &o.id,
                body.bytes.len(),
                &pulled_at,
            ))?)?;
            w.resource(&RawResource::from_value(&binary(
                &s.id,
                s.content_type(),
                &body.bytes,
                &pulled_at,
            ))?)?;
        }
        for d in signed_docs(&lists.iter().collect::<Vec<_>>()) {
            if let (Some(s), Some(day)) = (since, d.date.as_deref()) {
                if day < s {
                    continue;
                }
            }
            match fetch_file(reader, &d) {
                Ok((bytes, ct)) => {
                    let at = d.date.as_deref().map(day_instant).unwrap_or_else(|| pulled_at.clone());
                    w.resource(&RawResource::from_value(&document_reference(
                        &d,
                        &pid,
                        &o.id,
                        &ct,
                        bytes.len(),
                        &pulled_at,
                    ))?)?;
                    w.resource(&RawResource::from_value(&binary(&d.fhir_id(), &ct, &bytes, &at))?)?;
                }
                Err(e) if reader.over(&e) => return Err(e),
                Err(e) => w.skip(Skip::resource(
                    "DocumentReference",
                    d.fhir_id(),
                    "file_unreadable",
                    e.message(),
                )),
            }
        }
        Ok(())
    })();
    w.finish(crate::time::now_rfc3339(), result.as_ref().err())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_id_is_the_accounts_id() {
        assert_eq!(user_id(&json!({"id": 11})).unwrap(), "11");
        assert_eq!(user_id(&json!({"user": {"id": "u-1"}})).unwrap(), "u-1");
        assert!(user_id(&json!({"name": "x"})).is_err());
    }

    #[test]
    fn practices_come_as_a_list_or_inside_one() {
        let a = clinics(&json!([{"id": 1, "name": "Example Clinic"}])).unwrap();
        assert_eq!(
            a,
            vec![Clinic {
                id: "1".into(),
                name: Some("Example Clinic".into())
            }]
        );
        let b = clinics(&json!({"content": [{"clinicId": "c2"}]})).unwrap();
        assert_eq!(b[0].id, "c2");
        assert!(clinics(&json!({"x": 1})).is_err());
        assert!(clinics(&json!([{"name": "no id"}])).is_err());
    }

    #[test]
    fn the_patient_id_hides_the_user_id() {
        let a = patient_id("https://api.my-care-plan.com", "11");
        assert!(a.starts_with('m') && a.len() == 25, "{a}");
        assert!(!a.contains("11") || a.matches("11").count() < 2);
        assert_ne!(a, patient_id("https://api.my-care-plan.com", "12"));
        assert_ne!(patient_id("a", "bc"), patient_id("ab", "c"));
    }

    #[test]
    fn each_practice_has_its_documents_section() {
        let acct = Account {
            user_id: "7".into(),
            clinics: vec![Clinic {
                id: "3".into(),
                name: None,
            }],
        };
        let s = sections(&acct);
        assert!(s.iter().any(|x| x.path == "/api/users/7/documents/signed"));
        assert!(s
            .iter()
            .any(|x| x.id == "documents-3" && x.path == "/api/attachment/users/7/documents/clinics/3"));
    }

    #[test]
    fn files_come_from_both_lists_once_each() {
        let practice = json!([
            {"attachmentId": 5, "fileName": "a.pdf", "href": "/api/v8/attachment/a", "type": "example_notice",
             "signedAt": "2020-01-02T03:04:05+00:00", "hasAttachment": true, "id": 50},
            {"attachmentId": 6, "href": "/api/v8/attachment/b", "type": "x", "hasAttachment": false, "id": 60},
        ]);
        let signed = json!([
            {"entityId": "e1", "title": "Example notice", "items": [{"href": "/api/v8/attachment/a", "id": 5}]},
            {"entityId": "e2", "title": "Example consent", "items": [{"href": "/api/v8/attachment/c", "id": 7, "signedAt": "2021-03-04T00:00:00+00:00"}]},
        ]);
        let d = signed_docs(&[&practice, &signed]);
        assert_eq!(d.len(), 2, "{d:?}");
        assert_eq!(d[0].name, "Example notice");
        assert_eq!(d[0].date.as_deref(), Some("2020-01-02"));
        assert_eq!(d[0].fhir_id(), "doc-5");
        assert_eq!(
            (d[1].name.as_str(), d[1].date.as_deref()),
            ("Example consent", Some("2021-03-04"))
        );
    }

    #[test]
    fn snake_case_types_read_as_words() {
        assert_eq!(document_title("example_parking_form"), "Example parking form");
        assert_eq!(document_title("Already Words"), "Already Words");
    }

    #[test]
    fn ids_become_fhir_ids() {
        assert_eq!(fhir_id_part("a-1.b"), "a-1.b");
        assert_eq!(fhir_id_part("a/b").len(), 16);
        assert_eq!(thread_ids(&json!([{"id": 1}, {"threadId": "t"}, {}])), vec!["1", "t"]);
    }

    #[test]
    fn a_files_type_comes_from_its_bytes_first() {
        assert_eq!(
            content_type(Some("application/octet-stream"), b"%PDF-1.4"),
            "application/pdf"
        );
        assert_eq!(content_type(Some("image/png; x"), b"????"), "image/png");
        assert_eq!(content_type(None, b"????"), "application/octet-stream");
    }
}
