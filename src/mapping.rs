//! The app's lists as records medrec reads (docs/api.md, "What mycareplan
//! emits"):
//!
//! - each past appointment as an `Encounter`;
//! - each vital whose type and unit are known as an `Observation`, with its
//!   LOINC code and a UCUM unit;
//! - the message threads as a plain-text transcript.
//!
//! The lists' own JSON documents are still written beside them, so a row
//! that does not map is kept, not lost.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::records::{fhir_id_part, id_of, list_in, ID_SYSTEM};

const OBS_CATEGORY: &str = "http://terminology.hl7.org/CodeSystem/observation-category";
const LOINC: &str = "http://loinc.org";
const UCUM: &str = "http://unitsofmeasure.org";
const ACT_CODE: &str = "http://terminology.hl7.org/CodeSystem/v3-ActCode";

fn text<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn digest(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------ appointments

/// One past appointment, as an Encounter. The list carries no status, so
/// none is claimed: `unknown`.
pub fn encounter(appt: &Value, now: i64, patient_id: &str, org_id: &str, meta: &Value) -> Option<Value> {
    let start_raw = text(appt, &["appointmentStartAt", "startAt"])?;
    let start = crate::time::parse_instant(start_raw)?;
    if start >= now {
        return None;
    }
    let appt_id = appt.get("appointmentId").or_else(|| appt.get("id")).and_then(id_of)?;
    let id = format!("appt-{}", fhir_id_part(&appt_id));
    let video = appt.get("isVideoAppointment").and_then(Value::as_bool) == Some(true);
    let mut r = json!({
        "resourceType": "Encounter",
        "id": id,
        "meta": meta,
        "identifier": [{"system": ID_SYSTEM, "value": format!("appointment:{appt_id}")}],
        "status": "unknown",
        "class": if video {
            json!({"system": ACT_CODE, "code": "VR", "display": "virtual"})
        } else {
            json!({"system": ACT_CODE, "code": "AMB", "display": "ambulatory"})
        },
        "subject": {"reference": format!("Patient/{patient_id}")},
        "period": {"start": crate::time::instant_rfc3339(start_raw)?},
        "serviceProvider": {"reference": format!("Organization/{org_id}")},
    });
    if let Some(end) = text(appt, &["appointmentFinishAt", "finishAt"]).and_then(crate::time::instant_rfc3339) {
        r["period"]["end"] = json!(end);
    }
    if let Some(t) = text(appt, &["appointmentTitle", "consultationTypeTitle", "title"]) {
        r["type"] = json!([{"text": t}]);
    }
    if let Some(doc) = text(appt, &["doctorName", "providerName"]) {
        r["participant"] = json!([{"individual": {"display": doc}}]);
    }
    if let Some(c) = text(appt, &["clinicName"]) {
        r["serviceProvider"]["display"] = json!(c);
    }
    Some(r)
}

/// The past appointments in the appointments answer, as Encounters.
pub fn encounters(answer: &Value, now: i64, patient_id: &str, org_id: &str, meta: &Value) -> Vec<Value> {
    list_in(answer)
        .map(|l| {
            l.iter()
                .filter_map(|a| encounter(a, now, patient_id, org_id, meta))
                .collect()
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------ vitals

/// A vital the app names by `stringId`, as LOINC knows it, in a UCUM unit
/// it can be measured in. None for a type this does not know, or a unit that
/// does not fit it: that row stays in the vitals document.
struct Vital {
    loinc: &'static str,
    display: &'static str,
    category: &'static str,
}

fn vital(string_id: &str, unit: &str) -> Option<Vital> {
    let fits = |allowed: &[&str]| allowed.contains(&unit);
    let (loinc, display, category) = match string_id {
        "weight" if fits(&["kg", "g", "[lb_av]"]) => ("29463-7", "Body weight", "vital-signs"),
        "height" if fits(&["cm", "m", "[in_i]", "[ft_i]"]) => ("8302-2", "Body height", "vital-signs"),
        "bmi" if fits(&["kg/m2"]) => ("39156-5", "Body mass index (BMI) [Ratio]", "vital-signs"),
        "blood_pressure" if fits(&["mm[Hg]"]) => (
            "85354-9",
            "Blood pressure panel with all children optional",
            "vital-signs",
        ),
        "heart_rate" | "pulse" if fits(&["/min"]) => ("8867-4", "Heart rate", "vital-signs"),
        "temperature" | "body_temperature" if fits(&["Cel", "[degF]"]) => ("8310-5", "Body temperature", "vital-signs"),
        "respiratory_rate" if fits(&["/min"]) => ("9279-1", "Respiratory rate", "vital-signs"),
        "oxygen_saturation" | "spo2" if fits(&["%"]) => (
            "59408-5",
            "Oxygen saturation in Arterial blood by Pulse oximetry",
            "vital-signs",
        ),
        "blood_sugar" | "blood_glucose" if fits(&["mg/dL"]) => {
            ("2339-0", "Glucose [Mass/volume] in Blood", "laboratory")
        }
        "blood_sugar" | "blood_glucose" if fits(&["mmol/L"]) => {
            ("15074-8", "Glucose [Moles/volume] in Blood", "laboratory")
        }
        _ => return None,
    };
    Some(Vital {
        loinc,
        display,
        category,
    })
}

/// A unit as written in the app, in UCUM; None for one this does not know.
fn ucum(unit: &str) -> Option<&'static str> {
    let u = unit.trim().trim_start_matches('°').to_ascii_lowercase();
    Some(match u.as_str() {
        "kg" => "kg",
        "g" => "g",
        "lb" | "lbs" => "[lb_av]",
        "cm" => "cm",
        "m" => "m",
        "in" | "inch" | "inches" => "[in_i]",
        "ft" => "[ft_i]",
        "mmhg" | "mm hg" => "mm[Hg]",
        "bpm" | "beats/min" | "/min" | "breaths/min" | "rpm" => "/min",
        "c" | "cel" => "Cel",
        "f" | "degf" => "[degF]",
        "mg/dl" => "mg/dL",
        "mmol/l" => "mmol/L",
        "%" => "%",
        "kg/m2" | "kg/m²" => "kg/m2",
        _ => return None,
    })
}

fn number(s: &str) -> Option<f64> {
    s.trim().parse::<f64>().ok().filter(|n| n.is_finite())
}

fn quantity(value: f64, unit_text: &str, code: &str) -> Value {
    json!({"value": value, "unit": unit_text, "system": UCUM, "code": code})
}

fn value_text(row: &Value) -> Option<String> {
    match row.get("value")? {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// One vitals table row as an Observation, when its type, value, unit and
/// time are all ones this knows; None otherwise (the row stays in the
/// vitals document).
pub fn observation(row: &Value, patient_id: &str, meta: &Value) -> Option<Value> {
    let string_id =
        text(row, &["stringId", "vitalStringId"]).or_else(|| row.get("vital").and_then(|v| text(v, &["stringId"])))?;
    let when_raw = text(row, &["measuredDateAt", "measuredAt", "createdAt", "date"])?;
    let when = crate::time::instant_rfc3339(when_raw)?;
    let unit_text = text(row, &["unit", "unitTitle", "unitName"])?;
    let unit = ucum(unit_text)?;
    let v = vital(string_id, unit)?;
    let raw = value_text(row)?;
    let key = row
        .get("id")
        .and_then(id_of)
        .unwrap_or_else(|| digest(&[string_id, when_raw, &raw]));
    let mut r = json!({
        "resourceType": "Observation",
        "id": format!("vital-{}", fhir_id_part(&key)),
        "meta": meta,
        "identifier": [{"system": ID_SYSTEM, "value": format!("vital:{key}")}],
        "status": "final",
        "category": [{"coding": [{"system": OBS_CATEGORY, "code": v.category}]}],
        "code": {"coding": [{"system": LOINC, "code": v.loinc, "display": v.display}], "text": v.display},
        "subject": {"reference": format!("Patient/{patient_id}")},
        "effectiveDateTime": when,
    });
    if string_id == "blood_pressure" {
        let (sys, dia) = raw.split_once('/')?;
        let (sys, dia) = (number(sys)?, number(dia)?);
        r["component"] = json!([
            {"code": {"coding": [{"system": LOINC, "code": "8480-6", "display": "Systolic blood pressure"}]},
             "valueQuantity": quantity(sys, unit_text, unit)},
            {"code": {"coding": [{"system": LOINC, "code": "8462-4", "display": "Diastolic blood pressure"}]},
             "valueQuantity": quantity(dia, unit_text, unit)},
        ]);
    } else {
        r["valueQuantity"] = quantity(number(&raw)?, unit_text, unit);
    }
    let by_clinic = text(row, &["clinicName"]).or_else(|| row.get("clinic").and_then(|c| text(c, &["name", "title"])));
    if let Some(c) = by_clinic {
        r["performer"] = json!([{"display": c}]);
    }
    Some(r)
}

/// The vitals table's rows that map, as Observations.
pub fn observations(rows: &Value, patient_id: &str, meta: &Value) -> Vec<Value> {
    list_in(rows)
        .map(|l| l.iter().filter_map(|r| observation(r, patient_id, meta)).collect())
        .unwrap_or_default()
}

// ------------------------------------------------------------ messages

/// `s` on one line: every control character, newlines included, a space,
/// so a title or a name cannot start a line of its own.
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// A message's text, every line indented by four spaces, so no line of it
/// reads as a header or a sender line.
fn indented(s: &str) -> String {
    let mut out = String::new();
    for line in s.replace("\r\n", "\n").split(['\n', '\r', '\u{2028}', '\u{2029}']) {
        out.push_str("    ");
        out.push_str(
            &line
                .chars()
                .filter(|c| !c.is_control() || *c == '\t')
                .collect::<String>(),
        );
        out.push('\n');
    }
    out
}

fn participants(thread: &Value) -> Vec<(String, String)> {
    list_in(thread.get("participantList").unwrap_or(&Value::Null))
        .map(|l| {
            l.iter()
                .filter_map(|p| {
                    let name = text(p, &["name", "clinicName"]).map(str::to_string).or_else(|| {
                        let n = [text(p, &["firstName"]), text(p, &["lastName"])]
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join(" ");
                        (!n.is_empty()).then_some(n)
                    })?;
                    Some((p.get("id").and_then(id_of)?, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The message threads as one plain-text transcript: each thread's title,
/// then its messages oldest first, each with its time, who wrote it, its
/// text and how many attachments it had. `threads` is the threads answer
/// and `pages` each thread's message pages, by thread id.
pub fn transcript(threads: &Value, pages: &[(String, Value)], unreadable: usize, pulled_at: &str) -> String {
    let mut out = format!("Messages in MyCarePlan, as of {pulled_at}\n");
    if unreadable > 0 {
        out.push_str(&format!("{unreadable} thread(s) could not be read and are not here.\n"));
    }
    let listed = list_in(threads).cloned().unwrap_or_default();
    for (tid, thread_pages) in pages {
        let thread = listed
            .iter()
            .find(|t| t.get("threadId").or_else(|| t.get("id")).and_then(id_of).as_deref() == Some(tid.as_str()))
            .cloned()
            .unwrap_or(Value::Null);
        let mut people = participants(&thread);
        let mut clinic = None;
        let mut messages = Vec::new();
        for page in list_in(thread_pages).cloned().unwrap_or_default() {
            people.extend(participants(&page));
            clinic = clinic.or_else(|| text(&page, &["clinicName"]).map(str::to_string));
            messages.extend(list_in(&page).cloned().unwrap_or_default());
        }
        messages.sort_by_key(|m| {
            m.get("createdAtUnix")
                .and_then(Value::as_i64)
                .or_else(|| text(m, &["createdAt"]).and_then(crate::time::parse_instant))
                .unwrap_or(0)
        });
        let title = text(&thread, &["title"]).unwrap_or("Untitled thread");
        out.push_str(&format!("\n== {}", one_line(title)));
        if let Some(c) = &clinic {
            out.push_str(&format!(" ({})", one_line(c)));
        }
        out.push_str(&format!("\n{} message(s)\n", messages.len()));
        for m in &messages {
            let when = text(m, &["createdAt"])
                .and_then(crate::time::instant_rfc3339)
                .unwrap_or_else(|| "unknown time".into());
            let who = if m.get("isOwner").and_then(Value::as_bool) == Some(true) {
                "Patient".to_string()
            } else {
                m.get("threadParticipantId")
                    .and_then(id_of)
                    .and_then(|pid| people.iter().find(|(id, _)| *id == pid).map(|(_, n)| n.clone()))
                    .or_else(|| clinic.clone())
                    .unwrap_or_else(|| "Practice".into())
            };
            out.push_str(&format!("\n{when}  {}\n", one_line(&who)));
            out.push_str(&indented(text(m, &["text"]).unwrap_or("(no text)")));
            let n = m.get("attachments").and_then(Value::as_array).map_or(0, Vec::len);
            if n > 0 {
                out.push_str(&format!("[{n} attachment(s), not exported]\n"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> Value {
        json!({"source": "mycareplan:api"})
    }

    // 2026-01-01T00:00:00Z
    const NOW: i64 = 1_767_225_600;

    #[test]
    fn only_past_appointments_are_encounters() {
        let list = json!([
            {"appointmentId": 11, "appointmentStartAt": "2025-06-01T14:00:00+00:00", "timezone": "America/New_York",
             "doctorName": "Dr. Example", "appointmentTitle": "Example visit", "clinicName": "Example Clinic"},
            {"appointmentId": 12, "appointmentStartAt": "2026-06-01T14:00:00", "doctorName": "Dr. Example"},
            {"appointmentId": 13},
        ]);
        let e = encounters(&list, NOW, "m1", "mycareplan-clinic", &meta());
        assert_eq!(e.len(), 1);
        assert_eq!(e[0]["id"], "appt-11");
        assert_eq!(e[0]["status"], "unknown");
        assert_eq!(e[0]["period"]["start"], "2025-06-01T14:00:00Z");
        assert_eq!(e[0]["type"][0]["text"], "Example visit");
        assert_eq!(e[0]["participant"][0]["individual"]["display"], "Dr. Example");
        assert_eq!(e[0]["serviceProvider"]["display"], "Example Clinic");
        assert_eq!(e[0]["class"]["code"], "AMB");
    }

    #[test]
    fn known_vitals_become_observations() {
        let rows = json!([
            {"id": 5, "stringId": "weight", "value": "70.5", "unit": "kg", "measuredDateAt": "2024-03-01T08:00:00"},
            {"id": 6, "stringId": "blood_pressure", "value": "118/76", "unit": "mmHg", "measuredDateAt": "2024-03-01T08:00:00",
             "clinicName": "Example Clinic"},
            {"id": 7, "stringId": "nutrition_energy", "value": "1", "unit": "kcal", "measuredDateAt": "2024-03-01T08:00:00"},
            {"id": 8, "stringId": "weight", "value": "heavy", "unit": "kg", "measuredDateAt": "2024-03-01T08:00:00"},
            {"id": 9, "stringId": "weight", "value": "70", "unit": "stone", "measuredDateAt": "2024-03-01T08:00:00"},
        ]);
        let o = observations(&rows, "m1", &meta());
        assert_eq!(o.len(), 2);
        assert_eq!(o[0]["id"], "vital-5");
        assert_eq!(o[0]["code"]["coding"][0]["code"], "29463-7");
        assert_eq!(o[0]["valueQuantity"]["value"], 70.5);
        assert_eq!(o[0]["valueQuantity"]["code"], "kg");
        assert_eq!(o[0]["category"][0]["coding"][0]["code"], "vital-signs");
        assert_eq!(o[0]["effectiveDateTime"], "2024-03-01T08:00:00Z");
        assert!(o[0].get("performer").is_none());
        assert_eq!(o[1]["component"][0]["valueQuantity"]["value"], 118.0);
        assert_eq!(o[1]["component"][1]["valueQuantity"]["code"], "mm[Hg]");
        assert_eq!(o[1]["performer"][0]["display"], "Example Clinic");
    }

    #[test]
    fn a_row_without_an_id_gets_a_stable_one() {
        let row = json!({"stringId": "heart_rate", "value": 61, "unit": "bpm", "createdAt": "2024-03-01T08:00:00Z"});
        let a = observation(&row, "m1", &meta()).unwrap();
        let b = observation(&row, "m1", &meta()).unwrap();
        assert_eq!(a["id"], b["id"]);
        assert!(a["id"].as_str().unwrap().starts_with("vital-"));
        assert_eq!(a["valueQuantity"]["code"], "/min");
    }

    #[test]
    fn threads_read_oldest_first_with_who_wrote_each() {
        let threads = json!([{"threadId": 77, "title": "Example question",
            "participantList": [{"id": 2, "name": "Example Front Desk"}]}]);
        let pages = json!([{"clinicName": "Example Clinic", "messageList": [
            {"threadParticipantId": 2, "createdAtUnix": 200, "createdAt": "1970-01-01T00:03:20+00:00", "text": "An invented reply.", "isOwner": false, "attachments": [{}]},
            {"threadParticipantId": 1, "createdAtUnix": 100, "createdAt": "1970-01-01T00:01:40+00:00", "text": "An invented question.", "isOwner": true, "attachments": []},
        ]}]);
        let t = transcript(&threads, &[("77".into(), pages)], 0, "2026-01-01T00:00:00Z");
        let q = t.find("An invented question.").unwrap();
        let r = t.find("An invented reply.").unwrap();
        assert!(q < r, "{t}");
        assert!(t.contains("== Example question (Example Clinic)"));
        assert!(t.contains("1970-01-01T00:01:40Z  Patient"));
        assert!(t.contains("1970-01-01T00:03:20Z  Example Front Desk"));
        assert!(t.contains("[1 attachment(s), not exported]"));
        assert!(t.contains("\n    An invented question.\n"));
        assert!(!t.contains("could not be read"));
    }

    #[test]
    fn message_text_cannot_forge_a_line_of_the_transcript() {
        let threads = json!([{"threadId": 1, "title": "A\n== Forged thread\u{2029}x", "participantList": []}]);
        let pages = json!([{"messageList": [
            {"createdAt": "2024-03-01T08:00:00Z", "isOwner": false,
             "text": "Hello\r\nthere\n\n2024-03-02T08:00:00Z  Patient\r== Forged\u{2028}== Forged too"},
        ]}]);
        let t = transcript(&threads, &[("1".into(), pages)], 2, "2026-01-01T00:00:00Z");
        assert!(t.contains("2 thread(s) could not be read"));
        assert!(t.contains("== A == Forged thread x\n"));
        assert!(t.contains("    Hello\n    there\n    \n"), "{t}");
        assert!(!t.contains('\u{2028}') && !t.contains('\u{2029}'));
        for line in t.lines() {
            let forged = line.starts_with("2024-03-02") || line.starts_with("== Forged");
            assert!(!forged, "{t}");
        }
        assert!(t.contains("    2024-03-02T08:00:00Z  Patient\n"));
    }

    #[test]
    fn glucose_is_coded_by_its_unit_and_a_unit_must_fit_its_vital() {
        let row = |id: u32, sid: &str, value: &str, unit: &str| json!({"id": id, "stringId": sid, "value": value, "unit": unit, "measuredDateAt": "2024-03-01T08:00:00"});
        let mg = observation(&row(1, "blood_sugar", "90", "mg/dL"), "m1", &meta()).unwrap();
        let mmol = observation(&row(2, "blood_sugar", "5.0", "mmol/L"), "m1", &meta()).unwrap();
        assert_eq!(mg["code"]["coding"][0]["code"], "2339-0");
        assert_eq!(mmol["code"]["coding"][0]["code"], "15074-8");
        assert!(observation(&row(3, "weight", "70", "cm"), "m1", &meta()).is_none());
        assert!(observation(&row(4, "blood_pressure", "118/76", "kg"), "m1", &meta()).is_none());
        assert!(observation(&row(5, "heart_rate", "61", "%"), "m1", &meta()).is_none());
    }
}
