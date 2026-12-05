use std::fs::{File, OpenOptions};
use std::path::Path;

use serde::Serialize;

use crate::storage::StoredRun;

pub const POLICY_SCHEMA_VERSION: &str = "1.0";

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
    pub findings: Vec<ModulePolicyFinding>,
    pub limitations: Vec<String>,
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

    for event in run.events.iter().filter(|event| {
        event.source == "windows_module_snapshot"
            && event.event_type == "library_loaded"
            && event.subject.as_deref() == Some("loaded_module")
    }) {
        observed_modules = observed_modules.saturating_add(1);
        let Some(module_path) = event.target.as_deref() else {
            modules_without_absolute_paths = modules_without_absolute_paths.saturating_add(1);
            continue;
        };
        if !is_absolute_windows_path(module_path) {
            modules_without_absolute_paths = modules_without_absolute_paths.saturating_add(1);
            continue;
        }

        let Some((rule_id, title, explanation)) = classify_module_path(module_path) else {
            continue;
        };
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
        });
    }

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
    let overall_status = if !inventory_complete {
        "incomplete"
    } else if findings.is_empty() {
        "no_rule_matches"
    } else {
        "review_required"
    };

    let mut limitations = vec![
        "These path-based findings are review signals, not malware verdicts or proof that a module is unsafe.".to_string(),
        "The policy does not verify file hashes, digital signatures, publisher identity, file versions, ACLs, or loaded image contents.".to_string(),
        "Paths are classified lexically from the recorded module path; junctions, symbolic links, and other path aliases are not resolved by this policy.".to_string(),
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
            "{modules_without_absolute_paths} stored module events had no absolute module path and could not be classified by path rules."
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
        findings,
        limitations,
    })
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

    // Match only conventional drive-root profile and system locations. A UNC
    // share that happens to contain folders named Users, Downloads, or Temp
    // must not be classified as a local user or system directory.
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
    use super::{check_run, classify_module_path, is_absolute_windows_path};
    use crate::model::RuntimePassport;
    use crate::storage::{StoredEvent, StoredRun};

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
    fn findings_keep_the_source_event_id_and_inventory_gaps_are_explicit() {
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
                {
                    let mut summary = summary(false);
                    let mut metadata: serde_json::Value =
                        serde_json::from_str(&summary.metadata_json).unwrap();
                    metadata["observed_modules"] = serde_json::json!(2);
                    summary.metadata_json = metadata.to_string();
                    summary
                },
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert_eq!(report.overall_status, "incomplete");
        assert!(!report.collector_inventory_complete);
        assert!(!report.inventory_complete);
        assert_eq!(report.observed_modules, 2);
        assert_eq!(report.modules_without_absolute_paths, 1);
        assert_eq!(report.collector_modules_without_paths, Some(0));
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].finding_id, "P-0001");
        assert_eq!(report.findings[0].source_event_id, "module-event-7");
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
                {
                    let mut summary = summary(true);
                    let mut metadata: serde_json::Value =
                        serde_json::from_str(&summary.metadata_json).unwrap();
                    metadata["observed_modules"] = serde_json::json!(1);
                    summary.metadata_json = metadata.to_string();
                    summary
                },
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
    fn complete_inventory_without_rule_matches_is_reported_separately() {
        let run = run(
            "completed",
            vec![
                event(
                    "system-module",
                    "library_loaded",
                    "loaded_module",
                    Some(r"C:\Windows\System32\kernel32.dll"),
                ),
                {
                    let mut summary = summary(true);
                    let mut metadata: serde_json::Value =
                        serde_json::from_str(&summary.metadata_json).unwrap();
                    metadata["observed_modules"] = serde_json::json!(1);
                    summary.metadata_json = metadata.to_string();
                    summary
                },
            ],
        );
        let report = check_run(&run, 300).unwrap();
        assert_eq!(report.overall_status, "no_rule_matches");
        assert!(report.collector_inventory_complete);
        assert!(report.inventory_complete);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn collector_event_count_mismatch_keeps_policy_coverage_incomplete() {
        let mut inventory = summary(true);
        let mut metadata: serde_json::Value =
            serde_json::from_str(&inventory.metadata_json).unwrap();
        metadata["observed_modules"] = serde_json::json!(1);
        inventory.metadata_json = metadata.to_string();
        let run = run("completed", vec![inventory]);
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
        use std::time::{SystemTime, UNIX_EPOCH};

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
}
