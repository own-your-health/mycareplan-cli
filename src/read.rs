//! `patients list`, `records export` and `documents list|download`: the
//! commands that read the patient's records (`records` has the requests).

use std::io::Write;
use std::path::{Path, PathBuf};

use pk_cli_core::{output, CliError};
use pk_cli_documents::{fs_safe, Document, DownloadBatch, Paged, RangeArgs, SavedDocument, SkippedDocument};
use pk_med_records::{create_export_file, Finished, RecordsExport};

use crate::auth::Reader;
use crate::cli::{Command, DocumentsCmd, ExportArgs, PatientsCmd, RecordsCmd, BIN};
use crate::orgs::Org;
use crate::records::{self, Account, Section, SignedDoc};

/// The checks a reading command's arguments get before the vault or the
/// API is touched.
pub fn check_args(cmd: &Command, json: bool) -> Result<(), CliError> {
    match cmd {
        Command::Records(RecordsCmd::Export(args)) => export_args(args, json),
        Command::Documents(DocumentsCmd::List { range, .. }) => range.validate(),
        Command::Documents(DocumentsCmd::Download { id, all, output, .. }) => {
            if *all {
                if output.as_deref().is_some_and(|o| o == Path::new("-")) {
                    return Err(CliError::Usage("--all saves into a directory, not stdout".into()));
                }
                if let Some(dir) = output {
                    if dir.exists() && !dir.is_dir() {
                        return Err(CliError::Usage(format!(
                            "--all saves into a directory; {} is a file",
                            dir.display()
                        )));
                    }
                }
            } else {
                if json && output.as_deref() == Some(Path::new("-")) {
                    return Err(CliError::Usage(
                        "-o - writes the document to stdout, which is the output; drop --json".into(),
                    ));
                }
                if id.as_deref().is_none_or(|i| i.trim().is_empty()) {
                    return Err(CliError::Usage("give a document id from `documents list`".into()));
                }
                if let Some(path) = output {
                    if path != Path::new("-") && path.is_dir() {
                        return Err(CliError::Usage(format!(
                            "-o names the file to write; {} is a directory",
                            path.display()
                        )));
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn export_args(args: &ExportArgs, json: bool) -> Result<(), CliError> {
    if args.ndjson && json {
        return Err(CliError::Usage(
            "--ndjson writes the records stream, which is the output; drop --json".into(),
        ));
    }
    if let Some(s) = &args.since {
        pk_cli_core::dates::parse_iso(s)?;
    }
    if args.output.is_some() && !crate::auth::test_api() {
        return Err(CliError::Usage(
            "-o writes records to a plain file, which is for tests against a local server only".into(),
        )
        .with_remedy(format!(
            "pipe real records into medrec: `{BIN} records export --profile <NAME> --org <PRACTICE> --ndjson | medrec \
             import --from mycareplan ...`"
        )));
    }
    Ok(())
}

pub fn run(
    cmd: &Command,
    reader: &mut Reader,
    org_name: &str,
    org: &Org,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    match cmd {
        Command::Patients(PatientsCmd::List(_)) => patients(reader, org_name, org, json),
        Command::Records(RecordsCmd::Export(args)) => export(reader, org_name, org, args, json, quiet),
        Command::Documents(DocumentsCmd::List { range, .. }) => {
            let acct = records::account(reader)?;
            let (docs, total) = listed(reader, &acct, range)?;
            let mut page = Paged::new("document", docs.into_iter().map(|(d, _)| d).collect());
            page.total = Some(total);
            page.emit(json);
            Ok(())
        }
        Command::Documents(DocumentsCmd::Download { id, all, output, .. }) => {
            let acct = records::account(reader)?;
            if *all {
                download_all(reader, &acct, output.as_deref().unwrap_or(Path::new(".")), json)
            } else {
                download_one(
                    reader,
                    &acct,
                    id.as_deref().unwrap_or_default().trim(),
                    output.as_deref(),
                    json,
                )
            }
        }
        _ => unreachable!("app dispatches only the reading commands here"),
    }
}

/// The exit code of a stream that ended incomplete: its error's.
fn incomplete_exit(f: &Finished) -> i32 {
    f.trailer.error.as_ref().and_then(|e| e.exit_code).unwrap_or(1)
}

fn export(
    reader: &mut Reader,
    org_name: &str,
    org: &Org,
    args: &ExportArgs,
    json: bool,
    quiet: bool,
) -> Result<(), CliError> {
    let patient = args.patient.as_deref();
    let since = args.since.as_deref();
    let finished = match &args.output {
        Some(dir) => {
            let mut file = create_export_file(dir)?;
            let finished = records::export(
                reader,
                org_name,
                org,
                patient,
                since,
                std::io::BufWriter::new(&mut file),
            )?;
            let path = file.commit(&finished)?;
            let summary = RecordsExport::new(path.display().to_string(), &finished);
            if json {
                output::json(&serde_json::to_value(&summary).unwrap_or_default());
            } else if !quiet {
                eprintln!("wrote {} ({} resources)", path.display(), finished.trailer.total());
            }
            finished
        }
        None => {
            let stdout = std::io::stdout();
            records::export(reader, org_name, org, patient, since, stdout.lock())?
        }
    };
    if !quiet && args.output.is_none() {
        let mut counts: Vec<String> = finished
            .trailer
            .counts
            .iter()
            .map(|(k, n)| format!("{n} {k}"))
            .collect();
        if !finished.trailer.skipped.is_empty() {
            counts.push(format!("{} skipped", finished.trailer.skipped.len()));
        }
        eprintln!("exported {}", counts.join(", "));
    }
    if !finished.trailer.complete {
        // The trailer carries the error; exit without a second document.
        if let Some(e) = &finished.trailer.error {
            eprintln!("error: {} (the stream ends incomplete)", e.message);
        }
        let _ = std::io::stdout().flush();
        std::process::exit(incomplete_exit(&finished));
    }
    Ok(())
}

/// `patients list`: the one patient a login is.
fn patients(reader: &mut Reader, org_name: &str, org: &Org, json: bool) -> Result<(), CliError> {
    let acct = records::account(reader)?;
    let pid = records::patient_id(org.api.as_str(), &acct.user_id);
    let o = records::organization(org_name, org, &acct.clinics);
    let list = pk_med_records::patient_list(vec![records::context(&pid, &o.id)]);
    if json {
        output::json(&serde_json::to_value(&list).map_err(|e| CliError::Other(format!("serializing: {e}")))?);
    } else {
        println!("{pid}\t{}", o.name);
    }
    Ok(())
}

/// What a listed document is: a section the app shows, or a file.
enum Source {
    Section(Section),
    File(SignedDoc),
}

/// The name `--all` (and a download without -o) writes: `<date>-<id>.<ext>`,
/// unique by id and sorted by date.
fn file_name(id: &str, date: Option<&str>, ext: &str) -> String {
    let stem = match date {
        Some(d) => format!("{}-{}", fs_safe(d), fs_safe(id)),
        None => fs_safe(id),
    };
    format!("{stem}.{}", fs_safe(ext))
}

/// The files the account's document lists name. Reads those lists.
fn files(reader: &mut Reader, acct: &Account) -> Result<Vec<SignedDoc>, CliError> {
    let mut lists = Vec::new();
    for s in records::sections(acct) {
        if s.id == "signed-documents" || s.id.starts_with("documents-") {
            lists.push(reader.get_json(&s.path)?);
        }
    }
    Ok(records::signed_docs(&lists.iter().collect::<Vec<_>>()))
}

/// The sections first, then the files, newest first, within `range`, and
/// how many there are before `--limit`. Sections have no date of their own
/// and are listed only without --since and --until.
fn listed(reader: &mut Reader, acct: &Account, range: &RangeArgs) -> Result<(Vec<(Document, Source)>, u64), CliError> {
    let mut out = Vec::new();
    if range.since.is_none() && range.until.is_none() {
        for s in records::sections(acct) {
            let mut d = Document::new(s.id.clone(), s.title.clone());
            d.category = Some(records::SECTION_CATEGORY.into());
            d.file = Some(file_name(&s.id, None, s.ext()));
            out.push((d, Source::Section(s)));
        }
    }
    let mut docs: Vec<(Document, Source)> = files(reader, acct)?
        .into_iter()
        .filter(|f| in_range(f.date.as_deref(), range))
        .map(|f| {
            let mut doc = Document::new(f.fhir_id(), f.name.clone());
            doc.date = f.date.clone();
            doc.category = Some(records::DOC_CATEGORY.into());
            doc.file = Some(file_name(&doc.id, doc.date.as_deref(), "pdf"));
            (doc, Source::File(f))
        })
        .collect();
    docs.sort_by(|a, b| b.0.date.cmp(&a.0.date));
    out.extend(docs);
    let total = out.len() as u64;
    if let Some(n) = range.limit {
        out.truncate(n as usize);
    }
    Ok((out, total))
}

fn in_range(date: Option<&str>, range: &RangeArgs) -> bool {
    match date {
        Some(d) => range.since.as_deref().is_none_or(|s| d >= s) && range.until.as_deref().is_none_or(|u| d <= u),
        None => range.since.is_none() && range.until.is_none(),
    }
}

fn fetch(reader: &mut Reader, source: &Source) -> Result<Vec<u8>, CliError> {
    match source {
        Source::Section(s) => {
            let b = records::read_section(reader, s, &crate::time::now_rfc3339())?;
            // A transcript missing a thread is not saved as if whole.
            match b.unreadable_threads.into_iter().next() {
                Some(e) => {
                    let remedy = e.remedy().map(str::to_string).unwrap_or_else(|| {
                        format!(
                            "retry; `{} records export` writes the other threads and names the missing one as a skip",
                            crate::cli::BIN
                        )
                    });
                    Err(
                        CliError::Upstream(format!("a message thread would not read: {}", e.message()))
                            .with_remedy(remedy),
                    )
                }
                None => Ok(b.bytes),
            }
        }
        Source::File(d) => records::fetch_file(reader, d).map(|(b, _)| b),
    }
}

fn download_one(
    reader: &mut Reader,
    acct: &Account,
    id: &str,
    output: Option<&Path>,
    json: bool,
) -> Result<(), CliError> {
    let (all, _) = listed(reader, acct, &RangeArgs::default())?;
    let (doc, source) = all.into_iter().find(|(d, _)| d.id == id).ok_or_else(|| {
        CliError::NotFound("no document with that id".into())
            .with_remedy(format!("`{BIN} documents list` shows the ids"))
    })?;
    let bytes = fetch(reader, &source)?;
    if output == Some(Path::new("-")) {
        let mut out = std::io::stdout().lock();
        out.write_all(&bytes)
            .and_then(|_| out.flush())
            .map_err(|e| CliError::Other(format!("writing to stdout: {e}")))?;
        return Ok(());
    }
    let path: PathBuf = match output {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(doc.file.clone().unwrap_or_else(|| file_name(&doc.id, None, "bin"))),
    };
    crate::fsutil::write_private(&path, &bytes)?;
    pk_cli_documents::emit(&saved(&doc, &path, bytes.len()), json);
    Ok(())
}

/// What was written: `file` the leaf of the path, as documents/v1 says.
fn saved(doc: &Document, path: &Path, bytes: usize) -> SavedDocument {
    let mut s = SavedDocument::from_document(doc, path.display().to_string(), bytes as u64);
    s.file = path.file_name().map(|f| f.to_string_lossy().into_owned());
    s
}

fn download_all(reader: &mut Reader, acct: &Account, dir: &Path, json: bool) -> Result<(), CliError> {
    crate::fsutil::create_private_dir(dir)?;
    let mut done = Vec::new();
    let mut skipped = Vec::new();
    for (doc, source) in listed(reader, acct, &RangeArgs::default())?.0 {
        match fetch(reader, &source) {
            Ok(bytes) => {
                let path = dir.join(doc.file.clone().unwrap_or_else(|| file_name(&doc.id, None, "bin")));
                crate::fsutil::write_private(&path, &bytes)?;
                done.push(saved(&doc, &path, bytes.len()));
            }
            Err(e) if reader.over(&e) => return Err(e),
            Err(e) => skipped.push(SkippedDocument::new(doc.id.clone(), e.message()).with_code("unreadable")),
        }
    }
    pk_cli_documents::emit(
        &DownloadBatch::new(dir.display().to_string(), done).with_skipped(skipped),
        json,
    );
    Ok(())
}
