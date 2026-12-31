#[path = "../analysis/mod.rs"]
mod analysis;
#[path = "../model/mod.rs"]
mod model;
#[path = "../commands/recover.rs"]
mod recovery;
#[path = "../storage/mod.rs"]
mod storage;

use std::process::ExitCode;

fn main() -> ExitCode {
    recovery::run_standalone()
}

#[cfg(test)]
mod tests {
    use super::recovery::{recover_run, valid_run_id};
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
    fn run_ids_are_bounded_ascii_identifiers() {
        assert!(valid_run_id("run-42_abC"));
        assert!(!valid_run_id(""));
        assert!(!valid_run_id("run/42"));
        assert!(!valid_run_id("run 42"));
        assert!(!valid_run_id(&"a".repeat(129)));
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

    #[test]
    fn recovery_keeps_run_open_when_parent_pid_metadata_is_malformed() {
        let mut connection = storage::initialize(":memory:").expect("database should initialize");
        running_run(&mut connection, "malformed-parent-pid-run");
        storage::append_event(
            &mut connection,
            "malformed-parent-pid-run",
            &process_event(),
        )
        .expect("event should persist");
        connection
            .execute(
                "UPDATE events SET metadata_json = ?1 WHERE event_id = ?2",
                [r#"{"parent_pid":"42"}"#, "recovery-event-1"],
            )
            .expect("test event metadata should be changed");

        let error = recover_run(&mut connection, "malformed-parent-pid-run", 2_000)
            .expect_err("invalid parent PID metadata must prevent recovery");
        let stored = get_run(&connection, "malformed-parent-pid-run")
            .expect("run should be readable")
            .expect("run should exist");

        assert!(error.contains("parent_pid"));
        assert_eq!(stored.status, "running");
        assert_eq!(stored.ended_at_ms, None);
        assert_eq!(stored.passport.generated_at_ms, 1_000);
    }
}
