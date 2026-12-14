#![allow(dead_code)]

#[path = "../analysis/mod.rs"]
mod analysis;
#[path = "../collectors/mod.rs"]
mod collectors;
#[path = "../model/mod.rs"]
mod model;
#[path = "../storage/mod.rs"]
mod storage;

use collectors::{demo::DemoCollector, Collector};
use model::RuntimeSnapshot;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

fn current_unix_ms() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("System clock is before the Unix epoch: {error}"))?
        .as_millis()
        .try_into()
        .map_err(|_| "System clock is outside the supported timestamp range.".to_string())
}

fn run_id(started_at_ms: i64, process_id: u32) -> String {
    format!("demo_{started_at_ms}_{process_id}")
}

fn run_demo() -> Result<(), String> {
    let started_at_ms = current_unix_ms()?;
    let ended_at_ms = started_at_ms
        .checked_add(3)
        .ok_or_else(|| "Demo timestamp is outside the supported range.".to_string())?;
    let run_id = run_id(started_at_ms, std::process::id());

    let mut collector = DemoCollector;
    let mut events = collector.collect().map_err(|error| error.to_string())?;
    for (index, event) in events.iter_mut().enumerate() {
        event.id = format!("{run_id}_event_{index:03}");
        event.timestamp_ms = started_at_ms
            .checked_add(index as i64)
            .ok_or_else(|| "Demo event timestamp is outside the supported range.".to_string())?;
    }

    let snapshot = RuntimeSnapshot {
        schema_version: "0.1".to_string(),
        snapshot_id: run_id.clone(),
        application: "checkout-service".to_string(),
        started_at_ms,
        ended_at_ms: Some(ended_at_ms),
        events,
    };
    let passport = analysis::passport_from_snapshot(&snapshot, ended_at_ms);

    let (mut connection, database_path) =
        storage::open_default().map_err(|error| error.to_string())?;
    storage::save_snapshot_and_passport(&mut connection, &snapshot, &passport)
        .map_err(|error| error.to_string())?;

    println!("TraceFact synthetic demo run saved");
    println!("RUN_ID={run_id}");
    println!("Application: {}", snapshot.application);
    println!("Status: completed");
    println!("Events: {}", snapshot.events.len());
    println!("Database: {}", database_path.display());
    println!();
    println!("Inspect this run:");
    println!("  tracefact inspect {run_id}");
    println!();
    println!("Export its evidence:");
    println!("  tracefact export {run_id} tracefact_demo_evidence.json");
    println!();
    println!("The demo uses synthetic events. It does not exercise OS collectors.");
    println!("Its evidence scope is intentionally reported as unknown.");
    Ok(())
}

fn main() -> ExitCode {
    match run_demo() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("TraceFact demo could not create a sample run: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::run_id;

    #[test]
    fn demo_run_ids_are_path_safe_and_distinct_by_process_or_time() {
        let first = run_id(1_800_000_000_000, 1200);
        let second = run_id(1_800_000_000_001, 1200);
        let third = run_id(1_800_000_000_000, 1201);

        assert!(first
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'));
        assert_ne!(first, second);
        assert_ne!(first, third);
        assert!(first.len() <= 128);
    }
}
