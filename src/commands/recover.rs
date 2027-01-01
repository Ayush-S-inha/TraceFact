use crate::analysis;
use crate::model::{EventType, ProcessIdentity, RuntimeEvent, RuntimePassport, Sensitivity};
use crate::storage::{self, StoredRun};
use rusqlite::Connection;
use serde_json::Value;
use std::env;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn handle_recover(args: &[String]) -> ExitCode {
    run_recovery(args, "tracefact recover")
}

pub(super) fn run_standalone() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run_recovery(&args, "tracefact_recover")
}

fn run_recovery(args: &[String], command_name: &str) -> ExitCode {
    let [run_id, confirmation] = args else {
        print_usage(command_name);
        return ExitCode::FAILURE;
    };

    if confirmation != "--confirm-stopped" {
        eprintln!("Recovery requires --confirm-stopped.");
        print_usage(command_name);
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
            println!(
                "Review its collector coverage and limitations before interpreting the recovered Passport."
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("TraceFact recovery stopped without claiming success: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage(command_name: &str) {
    eprintln!("Usage:");
    eprintln!("  {command_name} <run_id> --confirm-stopped");
    eprintln!();
    eprintln!("Only recover a run after its original TraceFact collector process has stopped.");
}

pub(super) fn valid_run_id(value: &str) -> bool {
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

pub(super) fn recover_run(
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
        let parent_pid = match metadata.get("parent_pid") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let parent_pid = value.as_u64().ok_or_else(|| {
                    format!(
                        "event {} contains invalid parent_pid metadata; expected an unsigned 32-bit integer",
                        event.event_id
                    )
                })?;
                Some(u32::try_from(parent_pid).map_err(|_| {
                    format!(
                        "event {} contains out-of-range parent_pid metadata; expected an unsigned 32-bit integer",
                        event.event_id
                    )
                })?)
            }
        };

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
