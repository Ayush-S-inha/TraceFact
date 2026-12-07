use std::fs::{File, OpenOptions};
use std::path::Path;
#[cfg(windows)]
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::storage::StoredRun;

pub const POLICY_SCHEMA_VERSION: &str = "1.1";

const USER_DOWNLOADS_RULE: (&str, &str, &str) = (
    "MODULE_FROM_DOWNLOADS",
    "Loaded module from a user Downloads directory",
    "The module path is inside a user Downloads directory. Review whether this module is expected for this application.",
);
const USER_TEMP_RULE: (&str, &str, &str) = (
    "MODULE_FROM_TEMP",
    "Loaded module from a temporary directory",
    "The module path is inside a temporary directory. Review whether this module is expected for this application.",
);

#[derive(Debug, Clone, Serialize)]
pub struct ModulePolicyReport {
    pub policy_schema_version: String,
    pub generated_at_ms: i64,
    pub run_id: String,
    pub application: String,
    pub run_status: String,
    pub overall_status: String,
    pub collector_inventory_complete: bool,
    pub inventory_complete: bool,
    pub inventory_truncated: Option<bool>,
    pub processes_failed: Option<u64>,
    pub processes_skipped: Option<u64>,
    pub collector_modules_without_paths: Option<u64>,
    pub collector_observed_modules: Option<u64>,
    pub observed_modules: u64,
    pub modules_without_absolute_paths: u64,
    pub file_evidence_mode: String,
    pub file_evidence_complete: bool,
    pub file_evidence_checked: u64,
    pub files_present: u64,
    pub files_missing: u64,
    pub paths_not_regular_files: u64,
    pub files_unavailable: u64,
    pub files_not_checked: u64,
    pub module_files: Vec<ModuleFileEvidenceRecord>,
    pub findings: Vec<ModulePolicyFinding>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleFileEvidenceRecord {
    pub module_path: Option<String>,
    pub process_executable: Option<String>,
    pub process_pid: Option<u32>,
    pub source_event_id: String,
    pub status: String,
    pub file_size_bytes: Option<u64>,
    pub file_modified_at_ms: Option<i64>,
    pub error_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModulePolicyFinding {
    pub finding_id: String,
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub module_path: String,
    pub process_executable: Option<String>,
    pub process_pid: Option<u32>,
    pub source_event_id: String,
    pub explanation: String,
    pub file_evidence_status: Option<String>,
    pub file_size_bytes: Option<u64>,
    pub file_modified_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
struct ModuleFileEvidence {
    status: &'static str,
    file_size_bytes: Option<u64>,
    file_modified_at_ms: Option<i64>,
    error_kind: Option<&'static str>,
}

impl ModuleFileEvidence {
    fn not_checked(reason: &'static str) -> Self {
        Self {
            status: "not_checked",
            file_size_bytes: None,
            file_modified_at_ms: None,
            error_kind: Some(reason),
        }
    }
}

#[cfg(windows)]
fn inspect_module_file(path: &str) -> ModuleFileEvidence {
    // Skip explicit UNC paths. Drive-letter paths still use Windows path
    // resolution and may refer to mapped volumes or aliased directories.
    if !is_drive_root_path(path) {
        return ModuleFileEvidence::not_checked("unsupported_path");
    }

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => ModuleFileEvidence {
            status: "not_regular_file",
            file_size_bytes: None,
            file_modified_at_ms: None,
            error_kind: None,
        },
        Ok(metadata) => match metadata.modified().ok().and_then(system_time_to_unix_ms) {
            Some(file_modified_at_ms) => ModuleFileEvidence {
                status: "present",
                file_size_bytes: Some(metadata.len()),
                file_modified_at_ms: Some(file_modified_at_ms),
                error_kind: None,
            },
            None => ModuleFileEvidence {
                status: "unavailable",
                file_size_bytes: Some(metadata.len()),
                file_modified_at_ms: None,
                error_kind: Some("modified_time_unavailable"),
            },
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ModuleFileEvidence {
            status: "missing",
            file_size_bytes: None,
            file_modified_at_ms: None,
            error_kind: Some("not_found"),
        },
        Err(error) => unavailable_file_evidence(match error.kind() {
            std::io::ErrorKind::PermissionDenied => "permission_denied",
            _ => "io_error",
        }),
    }
}

#[cfg(any(windows, test))]
fn unavailable_file_evidence(error_kind: &'static str) -> ModuleFileEvidence {
    ModuleFileEvidence {
        status: "unavailable",
        file_size_bytes: None,
        file_modified_at_ms: None,
        error_kind: Some(error_kind),
    }
}

#[cfg(not(windows))]
fn inspect_module_file(_path: &str) -> ModuleFileEvidence {
    ModuleFileEvidence::not_checked("unsupported_platform")
}

#[cfg(windows)]
fn system_time_to_unix_ms(value: SystemTime) -> Option<i64> {
    let elapsed = value.duration_since(UNIX_EPOCH).ok()?;
    Some(i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}

pub fn check_run(run: &StoredRun, generated_at_ms: i64) -> Result<ModulePolicyReport, String> {
    if run.status != "completed" {
        return Err(format!(
            "Policy checks require a completed run; run '{}' has status '{}'.",
            run.run_id, run.status
        ));
    }

    let mut summaries = run.events.iter().filter(|event| {
        event.source == "windows_module_snapshot"
            && event.event_type == "library_inventory_status"
            && event.subject.as_deref() == Some("inventory_summary")
    });
    let summary = summaries.next().ok_or_else(|| {
        format!(
            "Run '{}' has no loaded-module inventory. Capture a process snapshot with `tracefact process <pid>` first.",
            run.run_id
        )
    })?;
    if summaries.next().is_some() {
        return Err(format!(
            "Run '{}' has multiple loaded-module inventory summaries; policy evaluation is ambiguous.",
            run.run_id
        ));
    }

    let summary_metadata: serde_json::Value = serde_json::from_str(&summary.metadata_json)
        .map_err(|error| format!("Module inventory summary is invalid JSON: {error}"))?;
    if !summary_metadata.is_object() {
        return Err("Module inventory summary metadata must be a JSON object.".to_string());
    }
    let inventory_truncated = summary_metadata
        .get("truncated")
        .and_then(serde_json::Value::as_bool);
    let processes_failed = summary_metadata
        .get("failed_processes")
        .and_then(serde_json::Value::as_u64);
    let processes_skipped = summary_metadata
        .get("processes_skipped")
        .and_then(serde_json::Value::as_u64);
    let collector_modules_without_paths = summary_metadata
        .get("modules_without_paths")
        .and_then(serde_json::Value::as_u64);
    let collector_observed_modules = summary_metadata
        .get("observed_modules")
        .and_then(serde_json::Value::as_u64);
    let collector_inventory_complete = summary_metadata
        .get("complete")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
        && inventory_truncated == Some(false)
        && processes_failed == Some(0)
        && processes_skipped == Some(0)
        && collector_modules_without_paths == Some(0);

    let mut findings = Vec::new();
    let mut modules_without_absolute_paths = 0_u64;
    let mut observed_modules = 0_u64;
    let mut file_evidence_checked = 0_u64;
    let mut files_present = 0_u64;
    let mut files_missing = 0_u64;
    let mut paths_not_regular_files = 0_u64;
    let mut files_unavailable = 0_u64;
    let mut files_not_checked = 0_u64;
    let mut module_files = Vec::new();

    for event in run.events.iter().filter(|event| {
        event.source == "windows_module_snapshot"
            && event.event_type == "library_loaded"
            && event.subject.as_deref() == Some("loaded_module")
    }) {
        observed_modules = observed_modules.saturating_add(1);
        let Some(module_path) = event.target.as_deref() else {
            modules_without_absolute_paths = modules_without_absolute_paths.saturating_add(1);
            files_not_checked = files_not_checked.saturating_add(1);
            module_files.push(module_file_record(
                event,
                None,
                ModuleFileEvidence::not_checked("path_missing"),
            ));
            continue;
        };
        if !is_absolute_windows_path(module_path) {
            modules_without_absolute_paths = modules_without_absolute_paths.saturating_add(1);
            files_not_checked = files_not_checked.saturating_add(1);
            module_files.push(module_file_record(
                event,
                Some(module_path),
                ModuleFileEvidence::not_checked("path_not_absolute"),
            ));
            continue;
        }

        if let Some((rule_id, title, explanation)) = classify_module_path(module_path) {
            findings.push(ModulePolicyFinding {
                finding_id: String::new(),
                rule_id: rule_id.to_string(),
                severity: "review".to_string(),
                title: title.to_string(),
                module_path: module_path.to_string(),
                process_executable: event.executable.clone(),
                process_pid: event.pid,
                source_event_id: event.event_id.clone(),
                explanation: explanation.to_string(),
                file_evidence_status: None,
                file_size_bytes: None,
                file_modified_at_ms: None,
            });
        }

        let evidence = inspect_module_file(module_path);
        module_files.push(module_file_record(event, Some(module_path), evidence));
        match evidence.status {
            "present" => {
                file_evidence_checked = file_evidence_checked.saturating_add(1);
                files_present = files_present.saturating_add(1);
                if evidence.file_size_bytes == Some(0) {
                    findings.push(file_finding(
                        event,
                        module_path,
                        evidence,
                        "MODULE_FILE_EMPTY",
                        "Loaded module path resolves to an empty file",
                        "The recorded module path currently resolves to a zero-byte file. Review the file and the timing of the observation.",
                    ));
                }
            }
            "missing" => {
                file_evidence_checked = file_evidence_checked.saturating_add(1);
                files_missing = files_missing.saturating_add(1);
                findings.push(file_finding(
                    event,
                    module_path,
                    evidence,
                    "MODULE_FILE_MISSING",
                    "Loaded module file is missing at inspection time",
                    "The recorded module path could not be found when this policy report was generated. The file may have moved or been removed after the module was loaded.",
                ));
            }
            "not_regular_file" => {
                file_evidence_checked = file_evidence_checked.saturating_add(1);
                paths_not_regular_files = paths_not_regular_files.saturating_add(1);
                findings.push(file_finding(
                    event,
                    module_path,
                    evidence,
                    "MODULE_PATH_NOT_FILE",
                    "Loaded module path does not resolve to a regular file",
                    "The recorded module path currently resolves to a filesystem object that is not a regular file. Review the path and observation context.",
                ));
            }
            "unavailable" => {
                file_evidence_checked = file_evidence_checked.saturating_add(1);
                files_unavailable = files_unavailable.saturating_add(1);
                findings.push(file_finding(
                    event,
                    module_path,
                    evidence,
                    "MODULE_FILE_UNAVAILABLE",
                    "Loaded module file metadata is incomplete",
                    "TraceFact could not obtain complete file metadata. The report cannot treat this as a missing file and evidence remains incomplete.",
                ));
            }
            _ => files_not_checked = files_not_checked.saturating_add(1),
        }
    }

    module_files.sort_by(|left, right| {
        (
            &left.module_path,
            &left.process_executable,
            &left.process_pid,
            &left.source_event_id,
        )
            .cmp(&(
                &right.module_path,
                &right.process_executable,
                &right.process_pid,
                &right.source_event_id,
            ))
    });
    findings.sort_by(|left, right| {
        (
            &left.rule_id,
            &left.module_path,
            &left.process_executable,
            &left.process_pid,
            &left.source_event_id,
        )
            .cmp(&(
                &right.rule_id,
                &right.module_path,
                &right.process_executable,
                &right.process_pid,
                &right.source_event_id,
            ))
    });
    for (index, finding) in findings.iter_mut().enumerate() {
        finding.finding_id = format!("P-{:04}", index + 1);
    }

    let inventory_complete = collector_inventory_complete
        && collector_observed_modules == Some(observed_modules)
        && modules_without_absolute_paths == 0;
    let file_evidence_complete = cfg!(windows)
        && files_not_checked == 0
        && files_unavailable == 0
        && file_evidence_checked == observed_modules;
    let overall_status = if !inventory_complete || !file_evidence_complete {
        "incomplete"
    } else if findings.is_empty() {
        "no_rule_matches"
    } else {
        "review_required"
    };

    let mut limitations = vec![
        "These path-based and file-metadata findings are review signals, not malware verdicts or proof that a module is unsafe.".to_string(),
        "File metadata is checked when the policy report is generated. A missing file may have been moved or removed after the module was loaded; the report does not establish the file state at load time.".to_string(),
        "The metadata check does not read file contents, calculate hashes, verify digital signatures, identify publishers, inspect file versions or ACLs, or inspect the loaded image in memory.".to_string(),
        "Paths are classified lexically. Filesystem metadata follows normal Windows path resolution; junctions, symbolic links, and other path aliases are not independently resolved or authenticated.".to_string(),
        "The module collector takes sequential per-process snapshots. Transient loads and modules in inaccessible or exited processes may not appear in the inventory.".to_string(),
    ];
    if !collector_inventory_complete {
        limitations.push(
            "The module collector reports incomplete coverage, truncation, missing required counters, failed/skipped processes, or modules without resolved paths. No-rule-match results cannot be treated as a clean inventory.".to_string(),
        );
    }
    if processes_failed.unwrap_or(0) > 0 || processes_skipped.unwrap_or(0) > 0 {
        limitations.push(format!(
            "The module summary reports {} process snapshot failures and {} skipped processes.",
            processes_failed.unwrap_or(0),
            processes_skipped.unwrap_or(0)
        ));
    }
    if inventory_truncated == Some(true) {
        limitations.push(
            "The module collector reached a configured process or module limit; the inventory was truncated.".to_string(),
        );
    }
    if collector_modules_without_paths.unwrap_or(0) > 0 {
        limitations.push(format!(
            "The module collector reported {} module entries without a resolved path; entries without a usable path may not have a corresponding loaded-module event.",
            collector_modules_without_paths.unwrap_or(0)
        ));
    }
    match collector_observed_modules {
        Some(expected) if expected != observed_modules => limitations.push(format!(
            "The module summary reports {expected} observed modules, but the run contains {observed_modules} stored module events. Policy coverage is incomplete."
        )),
        None => limitations.push(
            "The module summary does not report an observed-module count; stored module events cannot be checked against the collector count.".to_string(),
        ),
        _ => {}
    }
    if modules_without_absolute_paths > 0 {
        limitations.push(format!(
            "{modules_without_absolute_paths} stored module events had no absolute module path and could not be classified by path rules or inspected for file metadata."
        ));
    }
    if !cfg!(windows) {
        limitations.push(
            "On-disk module metadata inspection is supported only on Windows. This report was generated on another platform, so file evidence was not checked.".to_string(),
        );
    } else if files_not_checked > 0 {
        limitations.push(format!(
            "File metadata was not checked for {files_not_checked} module events. Explicit UNC paths are skipped; unresolved or unsupported paths also remain unchecked. Drive-letter paths may still use mapped volumes or aliased parent directories."
        ));
    }
    if files_unavailable > 0 {
        limitations.push(format!(
            "Windows could not inspect metadata for {files_unavailable} module files because of access or I/O errors. These results are unknown, not evidence that the files are missing."
        ));
    }
    limitations.push(format!(
        "On-disk file evidence: {file_evidence_checked} checked, {files_present} present, {files_missing} missing, {paths_not_regular_files} non-regular, {files_unavailable} unavailable, and {files_not_checked} not checked."
    ));
    if files_missing > 0 {
        limitations.push(format!(
            "{files_missing} recorded module paths did not resolve to files at policy inspection time. This does not show that the files were missing when Windows loaded them."
        ));
    }

    Ok(ModulePolicyReport {
        policy_schema_version: POLICY_SCHEMA_VERSION.to_string(),
        generated_at_ms,
        run_id: run.run_id.clone(),
        application: run.application.clone(),
        run_status: run.status.clone(),
        overall_status: overall_status.to_string(),
        collector_inventory_complete,
        inventory_complete,
        inventory_truncated,
        processes_failed,
        processes_skipped,
        collector_modules_without_paths,
        collector_observed_modules,
        observed_modules,
        modules_without_absolute_paths,
        file_evidence_mode: if cfg!(windows) {
            "windows_inspection_time".to_string()
        } else {
            "unsupported_platform".to_string()
        },
        file_evidence_complete,
        file_evidence_checked,
        files_present,
        files_missing,
        paths_not_regular_files,
        files_unavailable,
        files_not_checked,
        module_files,
        findings,
        limitations,
    })
}

fn module_file_record(
    event: &crate::storage::StoredEvent,
    module_path: Option<&str>,
    evidence: ModuleFileEvidence,
) -> ModuleFileEvidenceRecord {
    ModuleFileEvidenceRecord {
        module_path: module_path.map(str::to_string),
        process_executable: event.executable.clone(),
        process_pid: event.pid,
        source_event_id: event.event_id.clone(),
        status: evidence.status.to_string(),
        file_size_bytes: evidence.file_size_bytes,
        file_modified_at_ms: evidence.file_modified_at_ms,
        error_kind: evidence.error_kind.map(str::to_string),
    }
}

fn file_finding(
    event: &crate::storage::StoredEvent,
    module_path: &str,
    evidence: ModuleFileEvidence,
    rule_id: &str,
    title: &str,
    explanation: &str,
) -> ModulePolicyFinding {
    let detail = match evidence.error_kind {
        Some("permission_denied") => " Windows denied access to the path.",
        Some("io_error") => " The operating system returned an I/O error.",
        Some("modified_time_unavailable") => {
            " The operating system did not provide a usable last-modified timestamp."
        }
        Some("not_found") => " The path was not found.",
        _ => "",
    };
    ModulePolicyFinding {
        finding_id: String::new(),
        rule_id: rule_id.to_string(),
        severity: "review".to_string(),
        title: title.to_string(),
        module_path: module_path.to_string(),
        process_executable: event.executable.clone(),
        process_pid: event.pid,
        source_event_id: event.event_id.clone(),
        explanation: format!("{explanation}{detail}"),
        file_evidence_status: Some(evidence.status.to_string()),
        file_size_bytes: evidence.file_size_bytes,
        file_modified_at_ms: evidence.file_modified_at_ms,
    }
}

fn is_absolute_windows_path(path: &str) -> bool {
    is_drive_root_path(path) || path.starts_with("\\\\") || path.starts_with("//")
}

fn is_drive_root_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn classify_module_path(path: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let components: Vec<String> = path
        .replace('\\', "/")
        .split('/')
        .filter(|component| !component.is_empty())
        .map(str::to_lowercase)
        .collect();

    // A UNC share with similarly named folders is not a local Windows profile
    // or system directory.
    if components.len() >= 5
        && is_drive_component(&components[0])
        && components[1] == "users"
        && !components[2].is_empty()
        && components[3] == "downloads"
    {
        return Some(USER_DOWNLOADS_RULE);
    }

    if components.len() >= 7
        && is_drive_component(&components[0])
        && components[1] == "users"
        && !components[2].is_empty()
        && components[3] == "appdata"
        && components[4] == "local"
        && components[5] == "temp"
    {
        return Some(USER_TEMP_RULE);
    }

    if components.len() >= 4
        && is_drive_component(&components[0])
        && components[1] == "windows"
        && components[2] == "temp"
    {
        return Some(USER_TEMP_RULE);
    }

    if components.len() >= 3 && is_drive_component(&components[0]) && components[1] == "temp" {
        return Some(USER_TEMP_RULE);
    }
    None
}

fn is_drive_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

pub fn create_private_report_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::system_time_to_unix_ms;
    use super::{check_run, classify_module_path, is_absolute_windows_path, ModuleFileEvidence};
    use crate::model::RuntimePassport;
    use crate::storage::{StoredEvent, StoredRun};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn event(id: &str, event_type: &str, subject: &str, target: Option<&str>) -> StoredEvent {
        StoredEvent {
            event_id: id.to_string(),
            timestamp_ms: 100,
            event_type: event_type.to_string(),
            pid: Some(42),
            executable: Some("sample.exe".to_string()),
            subject: Some(subject.to_string()),
            target: target.map(str::to_string),
            metadata_json: "{}".to_string(),
            source: "windows_module_snapshot".to_string(),
            sensitivity: "PotentiallySensitive".to_string(),
        }
    }

    fn run(status: &str, events: Vec<StoredEvent>) -> StoredRun {
        StoredRun {
            run_id: "run-policy-test".to_string(),
            application: "sample.exe".to_string(),
            started_at_ms: 100,
            ended_at_ms: Some(200),
            status: status.to_string(),
            schema_version: "0.1".to_string(),
            passport: RuntimePassport {
                schema_version: "0.1".to_string(),
                passport_id: "passport-policy-test".to_string(),
                generated_at_ms: 200,
                application: "sample.exe".to_string(),
                observations: Default::default(),
                changes: Vec::new(),
            },
            events,
        }
    }

    fn summary(complete: bool) -> StoredEvent {
        let mut event = event(
            "module-summary",
            "library_inventory_status",
            "inventory_summary",
            None,
        );
        event.metadata_json = serde_json::json!({
            "complete": complete,
            "observed_modules": 0,
            "failed_processes": 0,
            "processes_skipped": 0,
            "truncated": false,
            "modules_without_paths": 0
        })
        .to_string();
        event
    }

    fn set_expected_modules(mut inventory: StoredEvent, count: u64) -> StoredEvent {
        let mut metadata: serde_json::Value =
            serde_json::from_str(&inventory.metadata_json).expect("summary JSON should parse");
        metadata["observed_modules"] = serde_json::json!(count);
        inventory.metadata_json = metadata.to_string();
        inventory
    }

    #[test]
    fn path_rules_match_user_downloads_and_temporary_directories() {
        assert_eq!(
            classify_module_path(r"C:\Users\Alice\Downloads\plugin.dll")
                .unwrap()
                .0,
            "MODULE_FROM_DOWNLOADS"
        );
        assert_eq!(
            classify_module_path(r"C:\Users\Alice\AppData\Local\Temp\plugin.dll")
                .unwrap()
                .0,
            "MODULE_FROM_TEMP"
        );
        assert_eq!(
            classify_module_path(r"C:\Windows\Temp\plugin.dll")
                .unwrap()
                .0,
            "MODULE_FROM_TEMP"
        );
        assert_eq!(
            classify_module_path(r"D:\Temp\plugin.dll").unwrap().0,
            "MODULE_FROM_TEMP"
        );
    }

    #[test]
    fn path_rules_are_case_insensitive_and_separator_agnostic() {
        assert_eq!(
            classify_module_path("c:/users/alice/downloads/plugin.dll")
                .unwrap()
                .0,
            "MODULE_FROM_DOWNLOADS"
        );
        assert_eq!(
            classify_module_path(r"C:\Users\Alice\APPDATA\LOCAL\TEMP\plugin.dll")
                .unwrap()
                .0,
            "MODULE_FROM_TEMP"
        );
    }

    #[test]
    fn path_rules_do_not_match_similar_folder_names_or_relative_paths() {
        assert!(classify_module_path(r"C:\Users\Alice\DownloadsBackup\plugin.dll").is_none());
        assert!(
            classify_module_path(r"C:\Users\Alice\AppData\Local\TempFiles\plugin.dll").is_none()
        );
        assert!(classify_module_path(r"C:\Apps\Users\Alice\Downloads\plugin.dll").is_none());
        assert!(classify_module_path(r"\\server\share\Users\Alice\Downloads\plugin.dll").is_none());
        assert!(classify_module_path("Downloads/plugin.dll").is_none());
        assert!(!is_absolute_windows_path("Downloads/plugin.dll"));
        assert!(is_absolute_windows_path(r"\\server\share\module.dll"));
    }

    #[test]
    fn findings_keep_source_event_ids_and_separate_path_from_file_coverage() {
        let run = run(
            "completed",
            vec![
                event(
                    "module-event-7",
                    "library_loaded",
                    "loaded_module",
                    Some(r"C:\Users\Alice\Downloads\plugin.dll"),
                ),
                event("module-event-8", "library_loaded", "loaded_module", None),
                set_expected_modules(summary(false), 2),
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert_eq!(report.overall_status, "incomplete");
        assert!(!report.collector_inventory_complete);
        assert!(!report.inventory_complete);
        assert_eq!(report.observed_modules, 2);
        assert_eq!(report.modules_without_absolute_paths, 1);
        assert_eq!(report.findings[0].source_event_id, "module-event-7");
        assert_eq!(report.files_not_checked, if cfg!(windows) { 1 } else { 2 });
        assert_eq!(report.module_files.len(), 2);
        assert!(report
            .module_files
            .iter()
            .any(|record| record.source_event_id == "module-event-7"));
        assert!(!report.file_evidence_complete);
    }

    #[test]
    fn non_absolute_module_event_paths_make_policy_coverage_incomplete() {
        let run = run(
            "completed",
            vec![
                event(
                    "relative-module",
                    "library_loaded",
                    "loaded_module",
                    Some("plugin.dll"),
                ),
                set_expected_modules(summary(true), 1),
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert!(report.collector_inventory_complete);
        assert!(!report.inventory_complete);
        assert_eq!(report.modules_without_absolute_paths, 1);
        assert_eq!(report.overall_status, "incomplete");
    }

    #[test]
    fn collector_reported_modules_without_paths_keep_inventory_incomplete() {
        let mut inventory = summary(true);
        let mut metadata: serde_json::Value =
            serde_json::from_str(&inventory.metadata_json).unwrap();
        metadata["modules_without_paths"] = serde_json::json!(2);
        inventory.metadata_json = metadata.to_string();

        let report = check_run(&run("completed", vec![inventory]), 300).unwrap();
        assert!(!report.collector_inventory_complete);
        assert!(!report.inventory_complete);
        assert_eq!(report.collector_modules_without_paths, Some(2));
        assert_eq!(report.overall_status, "incomplete");
    }

    #[test]
    fn missing_coverage_counters_do_not_produce_a_complete_inventory() {
        let mut inventory = summary(true);
        let mut metadata: serde_json::Value =
            serde_json::from_str(&inventory.metadata_json).unwrap();
        metadata
            .as_object_mut()
            .unwrap()
            .remove("processes_skipped");
        inventory.metadata_json = metadata.to_string();

        let report = check_run(&run("completed", vec![inventory]), 300).unwrap();
        assert!(!report.collector_inventory_complete);
        assert!(!report.inventory_complete);
        assert_eq!(report.processes_skipped, None);
        assert_eq!(report.overall_status, "incomplete");
    }

    #[test]
    fn complete_inventory_without_path_matches_remains_distinct_from_file_evidence() {
        let run = run(
            "completed",
            vec![
                event(
                    "system-module",
                    "library_loaded",
                    "loaded_module",
                    Some(r"\\server\share\kernel32.dll"),
                ),
                set_expected_modules(summary(true), 1),
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert!(report.collector_inventory_complete);
        assert!(report.inventory_complete);
        assert_eq!(report.files_not_checked, 1);
        assert_eq!(report.overall_status, "incomplete");
        assert!(report.findings.is_empty());
    }

    #[test]
    fn collector_event_count_mismatch_keeps_policy_coverage_incomplete() {
        let run = run("completed", vec![set_expected_modules(summary(true), 1)]);
        let report = check_run(&run, 300).unwrap();
        assert!(report.collector_inventory_complete);
        assert!(!report.inventory_complete);
        assert_eq!(report.collector_observed_modules, Some(1));
        assert_eq!(report.observed_modules, 0);
        assert_eq!(report.overall_status, "incomplete");
    }

    #[test]
    fn policy_check_rejects_non_completed_runs_and_missing_inventory() {
        let unfinished = run("interrupted", vec![summary(true)]);
        assert!(check_run(&unfinished, 300)
            .unwrap_err()
            .contains("require a completed run"));

        let no_inventory = run("completed", Vec::new());
        assert!(check_run(&no_inventory, 300)
            .unwrap_err()
            .contains("has no loaded-module inventory"));
    }

    #[test]
    fn report_file_creation_refuses_to_overwrite_an_existing_file() {
        use super::create_private_report_file;
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be valid")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("tracefact-policy-{suffix}.json"));
        let file = create_private_report_file(&path).expect("report should be created");
        drop(file);
        assert!(create_private_report_file(&path).is_err());
        std::fs::remove_file(path).expect("test report should be removed");
    }

    #[test]
    fn policy_check_rejects_duplicate_or_malformed_inventory_summaries() {
        let duplicate = run("completed", vec![summary(true), summary(true)]);
        assert!(check_run(&duplicate, 300)
            .unwrap_err()
            .contains("multiple loaded-module inventory summaries"));

        let mut malformed = summary(true);
        malformed.metadata_json = "[]".to_string();
        let invalid = run("completed", vec![malformed]);
        assert!(check_run(&invalid, 300)
            .unwrap_err()
            .contains("must be a JSON object"));
    }

    #[cfg(windows)]
    #[test]
    fn time_conversion_rejects_pre_epoch_values_and_keeps_valid_values() {
        assert_eq!(system_time_to_unix_ms(UNIX_EPOCH), Some(0));
        assert!(system_time_to_unix_ms(UNIX_EPOCH - std::time::Duration::from_millis(1)).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_evidence_distinguishes_existing_missing_directory_and_empty_files() {
        use super::inspect_module_file;
        use std::fs;
        use std::io::Write;
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir();
        let present_path = root.join(format!("tracefact-evidence-{suffix}.dll"));
        let empty_path = root.join(format!("tracefact-evidence-empty-{suffix}.dll"));
        let missing_path = root.join(format!("tracefact-evidence-missing-{suffix}.dll"));
        let mut present = fs::File::create(&present_path).unwrap();
        present.write_all(b"module evidence fixture").unwrap();
        drop(present);
        fs::File::create(&empty_path).unwrap();

        let present = inspect_module_file(&present_path.to_string_lossy());
        assert_eq!(present.status, "present");
        assert!(present.file_size_bytes.unwrap_or(0) > 0);
        assert!(present.file_modified_at_ms.is_some());
        assert_eq!(
            inspect_module_file(&empty_path.to_string_lossy()).file_size_bytes,
            Some(0)
        );
        assert_eq!(
            inspect_module_file(&missing_path.to_string_lossy()).status,
            "missing"
        );
        assert_eq!(
            inspect_module_file(&root.to_string_lossy()).status,
            "not_regular_file"
        );

        fs::remove_file(present_path).unwrap();
        fs::remove_file(empty_path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn missing_file_evidence_creates_a_review_finding_with_module_provenance() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let missing_path =
            std::env::temp_dir().join(format!("tracefact-evidence-absent-{suffix}.dll"));
        let path = missing_path.to_string_lossy().into_owned();
        let run = run(
            "completed",
            vec![
                event(
                    "module-missing-file-event",
                    "library_loaded",
                    "loaded_module",
                    Some(&path),
                ),
                set_expected_modules(summary(true), 1),
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert!(report.inventory_complete);
        assert!(report.file_evidence_complete);
        assert_eq!(report.files_missing, 1);
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "MODULE_FILE_MISSING")
            .expect("missing module path should create a review finding");
        assert_eq!(finding.source_event_id, "module-missing-file-event");
        assert_eq!(finding.file_evidence_status.as_deref(), Some("missing"));
        assert_eq!(
            report.module_files[0].source_event_id,
            "module-missing-file-event"
        );
        assert_eq!(report.module_files[0].status, "missing");
    }

    #[cfg(windows)]
    #[test]
    fn empty_file_evidence_creates_a_review_finding_with_module_provenance() {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let empty_path =
            std::env::temp_dir().join(format!("tracefact-evidence-empty-report-{suffix}.dll"));
        std::fs::File::create(&empty_path).unwrap();
        let path = empty_path.to_string_lossy().into_owned();
        let run = run(
            "completed",
            vec![
                event(
                    "module-empty-file-event",
                    "library_loaded",
                    "loaded_module",
                    Some(&path),
                ),
                set_expected_modules(summary(true), 1),
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert!(report.inventory_complete);
        assert!(report.file_evidence_complete);
        assert_eq!(report.files_present, 1);
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "MODULE_FILE_EMPTY")
            .expect("zero-byte module path should create a review finding");
        assert_eq!(finding.source_event_id, "module-empty-file-event");
        assert_eq!(finding.file_size_bytes, Some(0));
        std::fs::remove_file(empty_path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn directory_module_path_creates_a_non_regular_file_finding() {
        let path = std::env::temp_dir().to_string_lossy().into_owned();
        let run = run(
            "completed",
            vec![
                event(
                    "module-directory-event",
                    "library_loaded",
                    "loaded_module",
                    Some(&path),
                ),
                set_expected_modules(summary(true), 1),
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert_eq!(report.paths_not_regular_files, 1);
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "MODULE_PATH_NOT_FILE")
            .expect("directory path should create a review finding");
        assert_eq!(finding.source_event_id, "module-directory-event");
    }

    #[cfg(not(windows))]
    #[test]
    fn file_evidence_is_explicitly_unsupported_off_windows() {
        use super::inspect_module_file;
        let evidence = inspect_module_file(r"C:\Windows\System32\kernel32.dll");
        assert_eq!(evidence.status, "not_checked");
        assert_eq!(evidence.error_kind, Some("unsupported_platform"));
    }

    #[test]
    fn file_metadata_errors_keep_access_and_timestamp_failures_distinct() {
        let denied = super::unavailable_file_evidence("permission_denied");
        assert_eq!(denied.status, "unavailable");
        assert_eq!(denied.error_kind, Some("permission_denied"));

        let timestamp = super::unavailable_file_evidence("modified_time_unavailable");
        assert_eq!(timestamp.status, "unavailable");
        assert_eq!(timestamp.error_kind, Some("modified_time_unavailable"));
    }

    #[test]
    fn not_checked_evidence_is_never_counted_as_a_missing_file() {
        let evidence = ModuleFileEvidence::not_checked("unsupported_path");
        assert_eq!(evidence.status, "not_checked");
        assert_eq!(evidence.file_size_bytes, None);
        assert_eq!(evidence.file_modified_at_ms, None);
    }
}
