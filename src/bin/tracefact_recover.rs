#[path = "../analysis/mod.rs"]
mod analysis;
#[path = "../model/mod.rs"]
mod model;
#[path = "../storage/mod.rs"]
mod storage;

use std::env;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use model::{EventType, ProcessIdentity, RuntimeEvent, RuntimePassport, Sensitivity};
use rusqlite::Connection;
use serde_json::Value;
use storage::StoredRun;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let [run_id, confirmation] = args.as_slice() else {
        print_usage();
        return ExitCode::FAILURE;
    };

    if confirmation != "--confirm-stopped" {
        eprintln!("Recovery requires --confirm-stopped.");
        print_usage();
        return ExitCode::FAILURE;
    }
    if !valid_run_id(run_id) {
        eprintln!("Run ID must contain only ASCII letters, digits, hyphens, or underscores.");
        return ExitCode::FAILURE;
    }

    let (mut connection, database_path) = match storage::open_default() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("TraceFact recovery could not open local storage: {error}");
            return ExitCode::FAILURE;
        }
    };
    let ended_at_ms = match current_unix_ms() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("TraceFact recovery could not read the system clock: {error}");
            return ExitCode::FAILURE;
        }
    };

    match recover_run(&mut connection, run_id, ended_at_ms) {
        Ok((application, event_count, passport)) => {
            println!("TraceFact interrupted-run recovery");
            println!();
            println!("  Run ID:          {run_id}");
            println!("  Application:     {application}");
            println!("  Preserved events:{event_count:>7}");
            println!("  Final status:    interrupted");
            println!("  Passport ID:     {}", passport.passport_id);
            println!("  Database:        {}", database_path.display());
            println!();
            println!(
                "The run remains incomplete evidence and cannot be used as a completed baseline."
            );
            println!("Review its collector coverage and limitations before interpreting the recovered Passport.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("TraceFact recovery stopped without claiming success: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  tracefact_recover <run_id> --confirm-stopped");
    eprintln!();
    eprintln!("Only recover a run after its original TraceFact collector process has stopped.");
}

fn valid_run_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn current_unix_ms() -> Result<i64, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("system clock is before the Unix epoch: {error}"))?
        .as_millis();
    i64::try_from(millis)
        .map_err(|_| "system clock exceeds the supported timestamp range".to_string())
}

fn recover_run(
    connection: &mut Connection,
    run_id: &str,
    ended_at_ms: i64,
) -> Result<(String, usize, RuntimePassport), String> {
    let run = storage::get_run(connection, run_id)
        .map_err(|error| format!("could not read run {run_id}: {error}"))?
        .ok_or_else(|| format!("run {run_id} does not exist"))?;

    if run.status != "running" || run.ended_at_ms.is_some() {
        return Err(format!(
            "run {run_id} is not an open running record (status={}, ended_at_ms={:?}); no changes were made",
            run.status, run.ended_at_ms
        ));
    }

    let finalized_at_ms = ended_at_ms.max(run.started_at_ms);
    let passport = rebuild_passport(&run, finalized_at_ms)?;
    storage::finish_run_with_status(
        connection,
        run_id,
        finalized_at_ms,
        &passport,
        "interrupted",
    )
    .map_err(|error| {
        format!(
            "could not atomically finalize the run and its Passport; the transaction was not reported as successful: {error}"
        )
    })?;

    Ok((run.application, run.events.len(), passport))
}

fn rebuild_passport(run: &StoredRun, generated_at_ms: i64) -> Result<RuntimePassport, String> {
    let mut accumulator = analysis::PassportAccumulator::default();

    for event in &run.events {
        let event_type: EventType = serde_json::from_value(Value::String(event.event_type.clone()))
            .map_err(|error| {
                format!(
                    "event {} has an unsupported event type '{}': {error}",
                    event.event_id, event.event_type
                )
            })?;
        let sensitivity: Sensitivity =
            serde_json::from_value(Value::String(event.sensitivity.clone())).map_err(|error| {
                format!(
                    "event {} has an unsupported sensitivity '{}': {error}",
                    event.event_id, event.sensitivity
                )
            })?;
        let metadata: Value = serde_json::from_str(&event.metadata_json).map_err(|error| {
            format!(
                "event {} contains invalid stored metadata; recovery stopped rather than silently dropping it: {error}",
                event.event_id
            )
        })?;
        if matches!(
            &event_type,
            EventType::ProcessStart | EventType::ProcessExit | EventType::ProcessObserved
        ) && event.executable.is_none()
        {
            continue;
        }
        let parent_pid = metadata
            .get("parent_pid")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());

        let runtime_event = RuntimeEvent {
            id: event.event_id.clone(),
            timestamp_ms: event.timestamp_ms,
            event_type,
            process: ProcessIdentity {
                pid: event.pid.unwrap_or(0),
                executable: event.executable.clone().unwrap_or_default(),
                command_line: None,
                parent_pid,
            },
            subject: event.subject.clone().unwrap_or_default(),
            target: event.target.clone(),
            metadata,
            source: event.source.clone(),
            sensitivity,
        };
        accumulator.observe(&runtime_event);
    }

    let mut passport = accumulator.finish(&run.run_id, generated_at_ms, &run.application);
    // Preserve the primary key used by the initial Passport row.
    passport.passport_id = run.passport.passport_id.clone();
    Ok(passport)
}

#[cfg(test)]
mod tests {
    use super::recover_run;
    use crate::model::{
        EventType, ProcessIdentity, RuntimeEvent, RuntimePassport, RuntimeSnapshot, Sensitivity,
    };
    use crate::storage::{self, get_run};

    fn running_run(connection: &mut rusqlite::Connection, run_id: &str) {
        let snapshot = RuntimeSnapshot {
            schema_version: "0.1".to_string(),
            snapshot_id: run_id.to_string(),
            application: "sample.exe".to_string(),
            started_at_ms: 1_000,
            ended_at_ms: None,
            events: Vec::new(),
        };
        let passport = RuntimePassport {
            schema_version: "0.1".to_string(),
            passport_id: format!("passport-{run_id}"),
            generated_at_ms: 1_000,
            application: "sample.exe".to_string(),
            observations: Default::default(),
            changes: Vec::new(),
        };
        storage::begin_run(connection, &snapshot, &passport).expect("run should start");
    }

    fn process_event() -> RuntimeEvent {
        RuntimeEvent {
            id: "recovery-event-1".to_string(),
            timestamp_ms: 1_100,
            event_type: EventType::ProcessObserved,
            process: ProcessIdentity {
                pid: 42,
                executable: "sample-child.exe".to_string(),
                command_line: None,
                parent_pid: Some(10),
            },
            subject: "process".to_string(),
            target: Some("sample-child.exe".to_string()),
            metadata: serde_json::json!({"parent_pid": 10, "depth": 1}),
            source: "windows_process".to_string(),
            sensitivity: Sensitivity::SystemMetadata,
        }
    }

    #[test]
    fn recovery_preserves_events_and_rebuilds_passport() {
        let mut connection = storage::initialize(":memory:").expect("database should initialize");
        running_run(&mut connection, "abandoned-run");
        storage::append_event(&mut connection, "abandoned-run", &process_event())
            .expect("event should persist");

        let (application, event_count, passport) =
            recover_run(&mut connection, "abandoned-run", 2_000).expect("run should recover");
        let stored = get_run(&connection, "abandoned-run")
            .expect("run should be readable")
            .expect("run should exist");

        assert_eq!(application, "sample.exe");
        assert_eq!(event_count, 1);
        assert_eq!(stored.status, "interrupted");
        assert_eq!(stored.ended_at_ms, Some(2_000));
        assert_eq!(stored.events.len(), 1);
        assert_eq!(stored.passport.generated_at_ms, 2_000);
        assert_eq!(
            stored.passport.observations.processes,
            vec!["sample-child.exe"]
        );
        assert_eq!(passport.passport_id, "passport-abandoned-run");
    }

    #[test]
    fn recovery_refuses_to_change_an_already_finalized_run() {
        let mut connection = storage::initialize(":memory:").expect("database should initialize");
        let snapshot = RuntimeSnapshot {
            schema_version: "0.1".to_string(),
            snapshot_id: "completed-run".to_string(),
            application: "sample.exe".to_string(),
            started_at_ms: 1_000,
            ended_at_ms: Some(1_500),
            events: Vec::new(),
        };
        let passport = RuntimePassport {
            schema_version: "0.1".to_string(),
            passport_id: "passport-completed-run".to_string(),
            generated_at_ms: 1_500,
            application: "sample.exe".to_string(),
            observations: Default::default(),
            changes: Vec::new(),
        };
        storage::save_snapshot_and_passport(&mut connection, &snapshot, &passport)
            .expect("completed run should save");

        let error = recover_run(&mut connection, "completed-run", 2_000)
            .expect_err("completed run must not be recovered");
        let stored = get_run(&connection, "completed-run")
            .expect("run should remain readable")
            .expect("run should exist");

        assert!(error.contains("not an open running record"));
        assert_eq!(stored.status, "completed");
        assert_eq!(stored.ended_at_ms, Some(1_500));
        assert_eq!(stored.passport.generated_at_ms, 1_500);
    }

    #[test]
    fn recovery_does_not_finalize_when_stored_passport_row_is_missing() {
        let mut connection = storage::initialize(":memory:").expect("database should initialize");
        running_run(&mut connection, "missing-passport-run");
        storage::append_event(&mut connection, "missing-passport-run", &process_event())
            .expect("event should persist");
        connection
            .execute(
                "DELETE FROM passports WHERE run_id = ?1",
                ["missing-passport-run"],
            )
            .expect("test Passport should be removed");

        let error = recover_run(&mut connection, "missing-passport-run", 2_000)
            .expect_err("missing Passport should prevent finalization");
        let status: String = connection
            .query_row(
                "SELECT status FROM runs WHERE run_id = ?1",
                ["missing-passport-run"],
                |row| row.get(0),
            )
            .expect("run status should remain readable");
        let ended_at_ms: Option<i64> = connection
            .query_row(
                "SELECT ended_at_ms FROM runs WHERE run_id = ?1",
                ["missing-passport-run"],
                |row| row.get(0),
            )
            .expect("run end time should remain readable");

        assert!(error.contains("could not read run"));
        assert_eq!(status, "running");
        assert_eq!(ended_at_ms, None);
    }

    #[test]
    fn recovery_keeps_run_open_when_persisted_event_metadata_is_malformed() {
        let mut connection = storage::initialize(":memory:").expect("database should initialize");
        running_run(&mut connection, "malformed-run");
        storage::append_event(&mut connection, "malformed-run", &process_event())
            .expect("event should persist");
        connection
            .execute(
                "UPDATE events SET metadata_json = 'not-json' WHERE event_id = ?1",
                ["recovery-event-1"],
            )
            .expect("test event metadata should be changed");

        let error = recover_run(&mut connection, "malformed-run", 2_000)
            .expect_err("invalid metadata must prevent recovery");
        let stored = get_run(&connection, "malformed-run")
            .expect("run should remain readable")
            .expect("run should exist");

        assert!(error.contains("invalid stored metadata"));
        assert_eq!(stored.status, "running");
        assert_eq!(stored.ended_at_ms, None);
        assert_eq!(stored.passport.generated_at_ms, 1_000);
    }
}
