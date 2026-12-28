mod analysis;
mod cli;
mod collectors;
mod commands;
mod model;
mod storage;

use std::env;
use std::process::ExitCode;
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

#[cfg(windows)]
static RUN_ID_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
use crate::collectors::Collector;
#[cfg(windows)]
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
#[cfg(windows)]
use std::net::SocketAddr;
#[cfg(windows)]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::Receiver,
    Arc,
};
#[cfg(windows)]
use std::time::{Duration, Instant};

use crate::cli::{parse_duration, parse_pid, print_help};

fn run_process(pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut collector = collectors::windows_process::WindowsProcessCollector::new(pid);
        let (started_at_ms, snapshot_id) = new_run_identity("snap", None)?;

        let mut events = collector.collect().map_err(|error| error.to_string())?;

        if events.is_empty() {
            return Err(format!(
                "No process events were collected for PID {pid}. Check that the process still exists."
            ));
        }

        let process_count = events
            .iter()
            .filter(|event| event.source == "windows_process")
            .count();
        let module_events = collectors::windows_modules::collect_for_processes(&events, pid)
            .map_err(|error| error.to_string())?;
        let modules_observed = module_events
            .iter()
            .filter(|event| event.event_type == model::EventType::LibraryLoaded)
            .count();
        let inventory_complete = module_events
            .iter()
            .find(|event| event.event_type == model::EventType::LibraryInventoryStatus)
            .and_then(|event| event.metadata.get("complete"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        events.extend(module_events);
        for (index, event) in events.iter_mut().enumerate() {
            let sequence = u64::try_from(index)
                .map_err(|_| "Process snapshot exceeds the event sequence range.".to_string())?;
            event.id = run_event_id(&snapshot_id, sequence);
        }

        let application = events
            .iter()
            .find(|event| event.process.pid == collector.root_pid())
            .map(|event| event.process.executable.clone())
            .unwrap_or_else(|| format!("pid:{pid}"));

        let ended_at_ms = current_unix_ms()?;
        let snapshot = model::RuntimeSnapshot {
            schema_version: "0.1".to_string(),
            snapshot_id: snapshot_id.clone(),
            application: application.clone(),
            started_at_ms,
            ended_at_ms: Some(ended_at_ms),
            events,
        };
        let passport = analysis::passport_from_snapshot(&snapshot, ended_at_ms);

        let (mut connection, database_path) =
            storage::open_default().map_err(|error| error.to_string())?;
        storage::save_snapshot_and_passport(&mut connection, &snapshot, &passport)
            .map_err(|error| error.to_string())?;

        println!("TraceFact process");
        println!();
        println!("  Root process:    {application}");
        println!("  Root PID:        {pid}");
        println!("  Processes seen:  {process_count}");
        println!("  Modules seen:    {modules_observed}");
        println!(
            "  Module coverage: {}",
            if inventory_complete {
                "complete"
            } else {
                "incomplete; review the evidence summary"
            }
        );
        println!("  Saved locally:   yes");
        println!("  Database:        {}", database_path.display());
        println!("  Run ID:          {}", snapshot.snapshot_id);
        println!("  Passport ID:     {}", passport.passport_id);
        println!();
        println!("Runtime Passport");
        println!(
            "{}",
            serde_json::to_string_pretty(&passport)
                .map_err(|error| format!("Could not serialize Runtime Passport: {error}"))?
        );
    }

    #[cfg(not(windows))]
    {
        let _ = pid;
        return Err("The Windows process collector runs only on Windows.".to_string());
    }

    Ok(())
}

#[cfg(windows)]
#[derive(Debug, Clone)]
struct ActiveProcess {
    name: String,
    depth: u32,
    parent_pid: Option<u32>,
    creation_time_100ns: Option<u64>,
    tree_membership_verified: bool,
}

#[cfg(windows)]
const RETIRED_PROCESS_INSTANCE_LIMIT: usize = 4096;
#[cfg(windows)]
const PROCESS_START_FENCE_LIMIT: usize = 8192;
#[cfg(windows)]
const PENDING_PROCESS_EXIT_LIMIT: usize = 4096;
#[cfg(windows)]
const PROCESS_EXIT_REORDER_WINDOW: Duration = Duration::from_secs(1);

#[cfg(windows)]
fn process_pid_is_tracked(
    active: &BTreeMap<u32, ActiveProcess>,
    retired: &VecDeque<(u32, ActiveProcess)>,
    pid: u32,
) -> bool {
    active.contains_key(&pid) || retired.iter().any(|(retired_pid, _)| *retired_pid == pid)
}

#[cfg(windows)]
fn record_process_start_fence(
    fences: &mut HashMap<u32, u64>,
    pid: u32,
    creation_time_100ns: u64,
) -> Result<(), String> {
    if let Some(existing) = fences.get_mut(&pid) {
        // Keep the latest confirmed generation boundary for matching older exits.
        *existing = (*existing).max(creation_time_100ns);
        return Ok(());
    }
    if fences.len() >= PROCESS_START_FENCE_LIMIT {
        return Err(format!(
            "Process start reconciliation reached its {}-PID safety bound.",
            PROCESS_START_FENCE_LIMIT
        ));
    }
    fences.insert(pid, creation_time_100ns);
    Ok(())
}

#[cfg(windows)]
fn reconcile_process_exit(
    active: &mut BTreeMap<u32, ActiveProcess>,
    retired: &mut VecDeque<(u32, ActiveProcess)>,
    pid: u32,
    process_name: &str,
    event_time_100ns: u64,
    start_fences: &HashMap<u32, u64>,
) -> Option<(ActiveProcess, bool)> {
    if let Some(current) = active.get(&pid) {
        let Some(created) = current.creation_time_100ns else {
            return None;
        };
        if start_fences
            .get(&pid)
            .is_some_and(|fence| *fence > created && event_time_100ns >= *fence)
        {
            return None;
        }
        if event_time_100ns > created {
            if current.name != process_name {
                return None;
            }
            return active.remove(&pid).map(|process| (process, false));
        }
    }

    // A delayed exit can belong to a generation replaced in the PID map.
    // Never let it remove the newer generation.
    let current_created = active
        .get(&pid)
        .and_then(|process| process.creation_time_100ns);
    if current_created.is_some_and(|created| event_time_100ns >= created) {
        return None;
    }

    let candidate_index = retired
        .iter()
        .enumerate()
        .filter_map(|(index, (retired_pid, process))| {
            let created = process.creation_time_100ns?;
            (*retired_pid == pid
                && process.name == process_name
                && created < event_time_100ns
                && current_created.is_none_or(|current| event_time_100ns < current)
                && start_fences
                    .get(&pid)
                    .is_none_or(|fence| event_time_100ns < *fence))
            .then_some((index, created))
        })
        .max_by_key(|(_, created)| *created)
        .map(|(index, _)| index)?;
    retired
        .remove(candidate_index)
        .map(|(_, process)| (process, true))
}

#[cfg(windows)]
fn newer_live_generation_blocks_exit(
    active: &BTreeMap<u32, ActiveProcess>,
    retired: &VecDeque<(u32, ActiveProcess)>,
    pid: u32,
    live_creation_time_100ns: u64,
    event_time_100ns: u64,
) -> bool {
    let latest_tracked_creation = active
        .get(&pid)
        .and_then(|process| process.creation_time_100ns)
        .into_iter()
        .chain(retired.iter().filter_map(|(retired_pid, process)| {
            (*retired_pid == pid)
                .then_some(process.creation_time_100ns)
                .flatten()
        }))
        .max();

    latest_tracked_creation.is_some_and(|tracked| {
        live_creation_time_100ns > tracked && event_time_100ns >= live_creation_time_100ns
    })
}

#[cfg(windows)]
fn mark_process_identity_ambiguous(
    ambiguous_pids: &mut BTreeSet<u32>,
    pid: u32,
) -> Result<(), String> {
    if ambiguous_pids.contains(&pid) {
        return Ok(());
    }
    if ambiguous_pids.len() >= PROCESS_START_FENCE_LIMIT {
        return Err(format!(
            "Process identity reconciliation reached its {}-PID safety bound.",
            PROCESS_START_FENCE_LIMIT
        ));
    }
    ambiguous_pids.insert(pid);
    Ok(())
}

#[cfg(windows)]
fn process_is_same_generation(
    process: &ActiveProcess,
    live_creation_time_100ns: Option<u64>,
) -> bool {
    process.creation_time_100ns.is_some() && process.creation_time_100ns == live_creation_time_100ns
}

#[cfg(windows)]
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct NetworkFlowKey {
    pid: u32,
    process_creation_time_100ns: u64,
    first: SocketAddr,
    second: SocketAddr,
}

#[cfg(windows)]
impl NetworkFlowKey {
    fn new(
        pid: u32,
        process_creation_time_100ns: u64,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Self {
        let (first, second) = if source <= destination {
            (source, destination)
        } else {
            (destination, source)
        };
        Self {
            pid,
            process_creation_time_100ns,
            first,
            second,
        }
    }

    fn matches_endpoints(&self, pid: u32, source: SocketAddr, destination: SocketAddr) -> bool {
        let (first, second) = if source <= destination {
            (source, destination)
        } else {
            (destination, source)
        };
        self.pid == pid && self.first == first && self.second == second
    }
}

#[cfg(windows)]
#[derive(Debug, Clone)]
struct TrackedNetworkFlow {
    target: String,
    process: ActiveProcess,
    opened_at_100ns: u64,
    process_exit_time_100ns: Option<u64>,
}

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum NetworkPersistOutcome {
    Saved,
    Filtered,
    AttributionUnavailable(String),
}

#[cfg(windows)]
const WATCH_EVENT_BATCH_FLUSH_INTERVAL: Duration = Duration::from_millis(250);

#[cfg(windows)]
#[derive(Default)]
struct WatchBatchStats {
    network_events_saved: u64,
    filesystem_changes_saved: u64,
}

#[cfg(windows)]
fn flush_watch_event_batch(
    connection: &mut rusqlite::Connection,
    run_id: &str,
    batch: &mut storage::batch::EventBatch,
    passport: &mut analysis::PassportAccumulator,
    stats: &mut WatchBatchStats,
) -> Result<usize, String> {
    let committed = batch
        .flush(connection, run_id)
        .map_err(|error| format!("Could not flush event batch: {error}"))?;
    let count = committed.len();

    for event in committed {
        if event.subject != "watch_summary" {
            passport.observe(&event);
        }
        match event.source.as_str() {
            "windows_network_watch" if event.subject != "watch_summary" => {
                stats.network_events_saved = stats.network_events_saved.saturating_add(1);
            }
            "windows_filesystem_watch" if event.subject != "watch_summary" => {
                stats.filesystem_changes_saved = stats.filesystem_changes_saved.saturating_add(1);
            }
            _ => {}
        }
    }

    Ok(count)
}

#[cfg(windows)]
fn flush_watch_event_batch_with_retry(
    connection: &mut rusqlite::Connection,
    run_id: &str,
    batch: &mut storage::batch::EventBatch,
    passport: &mut analysis::PassportAccumulator,
    stats: &mut WatchBatchStats,
) -> Result<usize, String> {
    match flush_watch_event_batch(connection, run_id, batch, passport, stats) {
        Ok(count) => Ok(count),
        Err(first_error) => {
            match flush_watch_event_batch(connection, run_id, batch, passport, stats) {
                Ok(count) => Ok(count),
                Err(retry_error) => Err(format!(
                    "{first_error}; shutdown retry also failed: {retry_error}"
                )),
            }
        }
    }
}

#[cfg(windows)]
fn enqueue_watch_event(
    connection: &mut rusqlite::Connection,
    run_id: &str,
    batch: &mut storage::batch::EventBatch,
    event: model::RuntimeEvent,
    passport: &mut analysis::PassportAccumulator,
    stats: &mut WatchBatchStats,
) -> Result<(), String> {
    batch
        .push(event)
        .map_err(|error| format!("Could not queue runtime event: {error}"))?;
    if batch.is_full() {
        flush_watch_event_batch(connection, run_id, batch, passport, stats)?;
    }
    Ok(())
}

#[cfg(windows)]
fn cached_process_for_disconnect(
    operation: collectors::windows_network::NetworkOperation,
    pid: u32,
    source: SocketAddr,
    destination: SocketAddr,
    event_time_100ns: u64,
    active_process: Option<&ActiveProcess>,
    live_creation_time_100ns: Option<u64>,
    start_fence_100ns: Option<u64>,
    flow_targets: &HashMap<NetworkFlowKey, TrackedNetworkFlow>,
) -> Option<(NetworkFlowKey, TrackedNetworkFlow)> {
    if operation != collectors::windows_network::NetworkOperation::Disconnect {
        return None;
    }

    flow_targets
        .iter()
        .filter(|(key, flow)| {
            key.matches_endpoints(pid, source, destination)
                && flow.process.creation_time_100ns == Some(key.process_creation_time_100ns)
                && cached_flow_matches_disconnect(
                    event_time_100ns,
                    flow,
                    active_process,
                    live_creation_time_100ns,
                    start_fence_100ns,
                )
        })
        .max_by_key(|(_, flow)| flow.opened_at_100ns)
        .map(|(key, flow)| (key.clone(), flow.clone()))
}

#[cfg(windows)]
fn cached_flow_matches_disconnect(
    event_time_100ns: u64,
    flow: &TrackedNetworkFlow,
    active_process: Option<&ActiveProcess>,
    live_creation_time_100ns: Option<u64>,
    start_fence_100ns: Option<u64>,
) -> bool {
    if !flow.process.tree_membership_verified {
        return false;
    }
    let Some(flow_created) = flow.process.creation_time_100ns else {
        return false;
    };
    if event_time_100ns < flow.opened_at_100ns || event_time_100ns < flow_created {
        return false;
    }
    let live_is_same_instance = live_creation_time_100ns == Some(flow_created);
    // A disconnect can be emitted while Windows tears down a socket after its
    // process has exited. Keep the cached generation usable when an exit was
    // observed, but require a current process match or a recorded exit.
    if !live_is_same_instance && flow.process_exit_time_100ns.is_none() {
        return false;
    }
    if start_fence_100ns.is_some_and(|fence| fence > flow_created && event_time_100ns >= fence) {
        return false;
    }
    if live_creation_time_100ns.is_some_and(|live_created| {
        live_created != flow_created && event_time_100ns >= live_created
    }) {
        return false;
    }
    if active_process.is_some_and(|current| {
        current.creation_time_100ns != Some(flow_created)
            && current
                .creation_time_100ns
                .is_some_and(|created| event_time_100ns >= created)
    }) {
        return false;
    }
    true
}

#[cfg(windows)]
fn note_process_instance_exit(
    flow_targets: &mut HashMap<NetworkFlowKey, TrackedNetworkFlow>,
    pid: u32,
    creation_time_100ns: Option<u64>,
    exit_time_100ns: u64,
) {
    let Some(creation_time_100ns) = creation_time_100ns else {
        return;
    };
    for (key, flow) in flow_targets {
        if key.pid == pid && flow.process.creation_time_100ns == Some(creation_time_100ns) {
            flow.process_exit_time_100ns = Some(
                flow.process_exit_time_100ns
                    .map_or(exit_time_100ns, |current| current.min(exit_time_100ns)),
            );
        }
    }
}

#[cfg(windows)]
fn persist_network_observation(
    observation: collectors::windows_network::NetworkObservation,
    root_pid: u32,
    root_creation_time_100ns: u64,
    run_id: &str,
    active: &BTreeMap<u32, ActiveProcess>,
    process_start_fences: &HashMap<u32, u64>,
    ignored_pids_until: &mut HashMap<u32, (u64, Instant)>,
    unresolved_pids_until: &mut HashMap<u32, (u64, Instant)>,
    flow_targets: &mut HashMap<NetworkFlowKey, TrackedNetworkFlow>,
    event_batch: &mut storage::batch::EventBatch,
    connection: &mut rusqlite::Connection,
    passport: &mut analysis::PassportAccumulator,
    sequence: &mut u64,
    batch_stats: &mut WatchBatchStats,
) -> Result<NetworkPersistOutcome, String> {
    use collectors::windows_network::{endpoint, NetworkOperation};

    const FLOW_CACHE_LIMIT: usize = 8192;
    const NEGATIVE_PID_CACHE_TTL: Duration = Duration::from_secs(2);

    let now = Instant::now();
    ignored_pids_until.retain(|_, (_, expires_at)| *expires_at > now);
    unresolved_pids_until.retain(|_, (_, expires_at)| *expires_at > now);

    let source = SocketAddr::new(observation.source_ip, observation.source_port);
    let destination = SocketAddr::new(observation.destination_ip, observation.destination_port);
    let Some(event_time_100ns) =
        collectors::windows_process::unix_ms_to_filetime_100ns(observation.timestamp_ms)
    else {
        return Ok(NetworkPersistOutcome::AttributionUnavailable(
            "The TCP event timestamp could not be reconciled with a process creation time."
                .to_string(),
        ));
    };
    let live_creation_time_100ns =
        collectors::windows_process::process_creation_time_100ns(observation.process_id);

    // A disconnect can arrive after exit. Its cached flow identity is valid
    // only when the event timestamp belongs to that process generation.
    let cached_disconnect_flow = cached_process_for_disconnect(
        observation.operation,
        observation.process_id,
        source,
        destination,
        event_time_100ns,
        active.get(&observation.process_id),
        live_creation_time_100ns,
        process_start_fences.get(&observation.process_id).copied(),
        flow_targets,
    );
    if observation.operation == NetworkOperation::Disconnect && cached_disconnect_flow.is_none() {
        return Ok(NetworkPersistOutcome::AttributionUnavailable(
            "No cached connection identity matches this disconnect timestamp and process generation.".to_string(),
        ));
    }

    let process = if let Some((_, flow)) = &cached_disconnect_flow {
        flow.process.clone()
    } else if let Some(process) = active.get(&observation.process_id) {
        if !process.tree_membership_verified {
            return Ok(NetworkPersistOutcome::AttributionUnavailable(
                "The active process has unverified process-tree membership.".to_string(),
            ));
        }
        let Some(created) = process.creation_time_100ns else {
            return Ok(NetworkPersistOutcome::AttributionUnavailable(
                "The active process has no verified creation time.".to_string(),
            ));
        };
        if event_time_100ns < created
            || process_start_fences
                .get(&observation.process_id)
                .is_some_and(|fence| *fence > created && event_time_100ns >= *fence)
            || !process_is_same_generation(process, live_creation_time_100ns)
        {
            return Ok(NetworkPersistOutcome::AttributionUnavailable(
                "The TCP event does not match the active process generation for this PID."
                    .to_string(),
            ));
        }
        process.clone()
    } else {
        let Some(live_created) = live_creation_time_100ns else {
            return Ok(NetworkPersistOutcome::AttributionUnavailable(
                "Windows did not expose a creation time for the TCP event PID.".to_string(),
            ));
        };
        if event_time_100ns < live_created {
            return Ok(NetworkPersistOutcome::AttributionUnavailable(
                "The TCP event predates the current process generation for this PID.".to_string(),
            ));
        }

        if ignored_pids_until
            .get(&observation.process_id)
            .is_some_and(|(created, expires_at)| *created == live_created && *expires_at > now)
        {
            return Ok(NetworkPersistOutcome::Filtered);
        }
        if unresolved_pids_until
            .get(&observation.process_id)
            .is_some_and(|(created, expires_at)| *created == live_created && *expires_at > now)
        {
            return Ok(NetworkPersistOutcome::AttributionUnavailable(
                "A recent process snapshot failed. Tree membership is still unverified."
                    .to_string(),
            ));
        }

        let member = match collectors::windows_process::identify_process_in_tree_for_instance(
            root_pid,
            root_creation_time_100ns,
            observation.process_id,
        ) {
            Ok(member) => member,
            Err(error) => {
                if unresolved_pids_until.len() < 4096 {
                    unresolved_pids_until.insert(
                        observation.process_id,
                        (live_created, now + NEGATIVE_PID_CACHE_TTL),
                    );
                }
                return Ok(NetworkPersistOutcome::AttributionUnavailable(
                    error.to_string(),
                ));
            }
        };

        let Some(member) = member else {
            if ignored_pids_until.len() < 4096 {
                ignored_pids_until.insert(
                    observation.process_id,
                    (live_created, now + NEGATIVE_PID_CACHE_TTL),
                );
            }
            return Ok(NetworkPersistOutcome::Filtered);
        };
        if !member.tree_membership_verified || member.creation_time_100ns != Some(live_created) {
            return Ok(NetworkPersistOutcome::AttributionUnavailable(
                "The process-tree snapshot could not verify the TCP event generation.".to_string(),
            ));
        }

        ActiveProcess {
            name: member.name,
            depth: member.depth,
            parent_pid: member.parent_pid,
            creation_time_100ns: member.creation_time_100ns,
            tree_membership_verified: member.tree_membership_verified,
        }
    };

    let target = match observation.operation {
        NetworkOperation::Connect | NetworkOperation::Reconnect => {
            let target = endpoint(observation.destination_ip, observation.destination_port);
            let Some(process_creation_time_100ns) = process.creation_time_100ns else {
                return Ok(NetworkPersistOutcome::AttributionUnavailable(
                    "A TCP connect event has no verified process-instance creation time."
                        .to_string(),
                ));
            };
            let flow_key = NetworkFlowKey::new(
                observation.process_id,
                process_creation_time_100ns,
                source,
                destination,
            );
            if flow_targets.len() < FLOW_CACHE_LIMIT || flow_targets.contains_key(&flow_key) {
                flow_targets.insert(
                    flow_key,
                    TrackedNetworkFlow {
                        target: target.clone(),
                        process: process.clone(),
                        opened_at_100ns: event_time_100ns,
                        process_exit_time_100ns: None,
                    },
                );
            }
            Some(target)
        }
        NetworkOperation::Accept => {
            let target = endpoint(observation.source_ip, observation.source_port);
            let Some(process_creation_time_100ns) = process.creation_time_100ns else {
                return Ok(NetworkPersistOutcome::AttributionUnavailable(
                    "A TCP accept event has no verified process-instance creation time."
                        .to_string(),
                ));
            };
            let flow_key = NetworkFlowKey::new(
                observation.process_id,
                process_creation_time_100ns,
                source,
                destination,
            );
            if flow_targets.len() < FLOW_CACHE_LIMIT || flow_targets.contains_key(&flow_key) {
                flow_targets.insert(
                    flow_key,
                    TrackedNetworkFlow {
                        target: target.clone(),
                        process: process.clone(),
                        opened_at_100ns: event_time_100ns,
                        process_exit_time_100ns: None,
                    },
                );
            }
            Some(target)
        }
        NetworkOperation::Disconnect => cached_disconnect_flow
            .as_ref()
            .and_then(|(flow_key, _)| flow_targets.remove(flow_key))
            .map(|flow| flow.target),
    };

    let next_sequence = (*sequence)
        .checked_add(1)
        .ok_or_else(|| "Network event sequence exhausted.".to_string())?;
    let relationship = if observation.process_id == root_pid {
        "root"
    } else {
        "child"
    };
    let runtime_event = model::RuntimeEvent {
        id: run_event_id(run_id, next_sequence),
        timestamp_ms: observation.timestamp_ms,
        event_type: model::EventType::NetworkConnection,
        process: model::ProcessIdentity {
            pid: observation.process_id,
            executable: process.name.clone(),
            command_line: None,
            parent_pid: process.parent_pid,
        },
        subject: "tcp".to_string(),
        target: target.clone(),
        metadata: serde_json::json!({
            "protocol": "tcp",
            "operation": observation.operation.as_str(),
            "source_ip": observation.source_ip.to_string(),
            "source_port": observation.source_port,
            "destination_ip": observation.destination_ip.to_string(),
            "destination_port": observation.destination_port,
            "root_pid": root_pid,
            "parent_pid": process.parent_pid,
            "depth": process.depth,
            "relationship": relationship,
            "process_instance_id": collectors::windows_process::process_instance_id(
                observation.process_id,
                process.creation_time_100ns,
            ),
            "process_creation_time_100ns": process.creation_time_100ns,
            "identity_verified": process.creation_time_100ns.is_some(),
            "tree_membership_verified": process.tree_membership_verified
        }),
        source: "windows_network_watch".to_string(),
        sensitivity: model::Sensitivity::SystemMetadata,
    };

    *sequence = next_sequence;
    enqueue_watch_event(
        connection,
        run_id,
        event_batch,
        runtime_event,
        passport,
        batch_stats,
    )?;

    match observation.operation {
        NetworkOperation::Connect | NetworkOperation::Reconnect => println!(
            "  + tcp {}: {} (PID {}) -> {}",
            observation.operation.as_str(),
            process.name,
            observation.process_id,
            target.as_deref().unwrap_or("endpoint unavailable")
        ),
        NetworkOperation::Accept => println!(
            "  + tcp accept: {} (PID {}) <- {}",
            process.name,
            observation.process_id,
            target.as_deref().unwrap_or("peer unavailable")
        ),
        NetworkOperation::Disconnect => println!(
            "  - tcp disconnect: {} (PID {}){}",
            process.name,
            observation.process_id,
            target
                .as_ref()
                .map(|value| format!(" -> {value}"))
                .unwrap_or_default()
        ),
    }

    Ok(NetworkPersistOutcome::Saved)
}

#[cfg(windows)]
fn drain_network_queue(
    receiver: &Receiver<collectors::windows_network::NetworkWatchMessage>,
    disconnected_is_error: bool,
    root_pid: u32,
    root_creation_time_100ns: u64,
    run_id: &str,
    active: &BTreeMap<u32, ActiveProcess>,
    process_start_fences: &HashMap<u32, u64>,
    ignored_pids_until: &mut HashMap<u32, (u64, Instant)>,
    unresolved_pids_until: &mut HashMap<u32, (u64, Instant)>,
    flow_targets: &mut HashMap<NetworkFlowKey, TrackedNetworkFlow>,
    event_batch: &mut storage::batch::EventBatch,
    connection: &mut rusqlite::Connection,
    passport: &mut analysis::PassportAccumulator,
    sequence: &mut u64,
    batch_stats: &mut WatchBatchStats,
    network_events_filtered: &mut u64,
    network_attribution_failures: &mut u64,
    first_attribution_error: &mut Option<String>,
) -> Result<Option<String>, String> {
    use collectors::windows_network::NetworkWatchMessage;
    use std::sync::mpsc::TryRecvError;

    // Limit each pass so a busy ETW queue cannot starve process lifecycle events.
    const MAX_MESSAGES_PER_DRAIN: usize = 1024;

    let mut first_error = None;
    let mut drained = 0_usize;
    loop {
        if drained >= MAX_MESSAGES_PER_DRAIN {
            break;
        }

        match receiver.try_recv() {
            Ok(message) => {
                drained += 1;
                match message {
                    NetworkWatchMessage::Event(observation) => {
                        match persist_network_observation(
                            observation,
                            root_pid,
                            root_creation_time_100ns,
                            run_id,
                            active,
                            process_start_fences,
                            ignored_pids_until,
                            unresolved_pids_until,
                            flow_targets,
                            event_batch,
                            connection,
                            passport,
                            sequence,
                            batch_stats,
                        )? {
                            NetworkPersistOutcome::Saved => {}
                            NetworkPersistOutcome::Filtered => {
                                *network_events_filtered =
                                    (*network_events_filtered).saturating_add(1);
                            }
                            NetworkPersistOutcome::AttributionUnavailable(message) => {
                                *network_attribution_failures =
                                    (*network_attribution_failures).saturating_add(1);
                                if first_attribution_error.is_none() {
                                    *first_attribution_error = Some(message);
                                }
                            }
                        }
                    }
                    NetworkWatchMessage::Error(message) => {
                        if first_error.is_none() {
                            first_error = Some(message);
                        }
                    }
                }
            }
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => {
                if disconnected_is_error && first_error.is_none() {
                    first_error = Some(
                        "Windows network event watcher disconnected unexpectedly.".to_string(),
                    );
                }
                break;
            }
        }
    }

    Ok(first_error)
}

#[cfg(windows)]
fn run_watch(pid: u32, duration_seconds: Option<u64>) -> Result<(), String> {
    use collectors::windows_network::WindowsNetworkEventWatcher;
    use collectors::windows_process::{
        build_process_exit_event, build_process_lifecycle_event, build_process_watch_summary_event,
        filetime_to_unix_ms, process_creation_time_100ns, process_pid_is_present,
        snapshot_process_tree, wait_for_watchers, ProcessWatchControl, ProcessWatchEvent,
        WindowsProcessEventWatcher, PROCESS_EVENT_QUEUE_CAPACITY,
    };

    let requested_root_creation_time_100ns = process_creation_time_100ns(pid)
        .ok_or_else(|| format!("Could not verify the creation time for root PID {pid}."))?;
    let (started_at_ms, run_id) = new_run_identity("watch", Some(pid))?;

    // Register Ctrl+C before creating the run record. A handler setup error
    // must leave the database without an unfinished watch.
    let stop_requested = Arc::new(AtomicBool::new(false));
    let stop_handler = Arc::clone(&stop_requested);
    ctrlc::set_handler(move || {
        stop_handler.store(true, Ordering::SeqCst);
    })
    .map_err(|error| format!("Ctrl+C handler setup: {error}"))?;

    let (mut connection, database_path) =
        storage::open_default().map_err(|error| error.to_string())?;

    // Start ETW before the WMI process watchers. If ETW startup fails, no
    // process watcher threads have started and no event consumer is needed.
    let mut network_watcher =
        WindowsNetworkEventWatcher::start().map_err(|error| error.to_string())?;
    let watcher = WindowsProcessEventWatcher::start();
    if let Err(error) = wait_for_watchers(&watcher, Duration::from_secs(10)) {
        let stop_result = network_watcher.stop();
        return Err(match stop_result {
            Ok(()) => error.to_string(),
            Err(stop_error) => format!("{error}; additionally, {stop_error}"),
        });
    }
    let receiver = watcher.receiver();
    let control_receiver = watcher.control_receiver();

    let initial_events = match snapshot_process_tree(pid, &run_id) {
        Ok(events) => events,
        Err(error) => {
            let stop_result = network_watcher.stop();
            return Err(match stop_result {
                Ok(()) => error.to_string(),
                Err(stop_error) => format!("{error}; additionally, {stop_error}"),
            });
        }
    };
    let root_event = initial_events
        .iter()
        .find(|event| event.process.pid == pid)
        .ok_or_else(|| format!("Process with PID {pid} was not found."))?;
    let application = root_event.process.executable.clone();
    let root_creation_time_100ns = root_event
        .metadata
        .get("process_creation_time_100ns")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("Could not verify the creation time for root PID {pid}."))?;
    if root_creation_time_100ns != requested_root_creation_time_100ns {
        watcher.stop_event_collection();
        let stop_result = network_watcher.stop();
        return Err(match stop_result {
            Ok(()) => format!("Root PID {pid} was reused before the process snapshot completed."),
            Err(stop_error) => format!(
                "Root PID {pid} was reused before the process snapshot completed; additionally, {stop_error}"
            ),
        });
    }

    let initial_snapshot = model::RuntimeSnapshot {
        schema_version: "0.1".to_string(),
        snapshot_id: run_id.clone(),
        application: application.clone(),
        started_at_ms,
        ended_at_ms: None,
        events: vec![],
    };
    let initial_passport =
        analysis::PassportAccumulator::default().finish(&run_id, started_at_ms, &application);
    storage::begin_run_with_events(
        &mut connection,
        &initial_snapshot,
        &initial_passport,
        &initial_events,
    )
    .map_err(|error| error.to_string())?;

    let mut active = BTreeMap::<u32, ActiveProcess>::new();
    let mut retired_processes = VecDeque::<(u32, ActiveProcess)>::new();
    let mut retired_process_instances_evicted = 0_usize;
    let mut reconciled_pid_reuse_events = 0_usize;
    let mut process_events_unclassified = 0_usize;
    let mut process_start_fences = HashMap::<u32, u64>::new();
    let mut ambiguous_process_pids = BTreeSet::<u32>::new();
    let mut pending_process_exits =
        VecDeque::<(Instant, collectors::windows_process::ProcessStopTrace)>::new();
    let mut passport = analysis::PassportAccumulator::default();
    let mut sequence = 0_u64;
    let mut network_events_filtered = 0_u64;
    let mut network_attribution_failures = 0_u64;
    let mut first_attribution_error = None;
    let mut ignored_pids_until = HashMap::<u32, (u64, Instant)>::new();
    let mut unresolved_pids_until = HashMap::<u32, (u64, Instant)>::new();
    let mut flow_targets = HashMap::<NetworkFlowKey, TrackedNetworkFlow>::new();
    let mut event_batch = storage::batch::EventBatch::new(storage::batch::DEFAULT_EVENT_BATCH_SIZE)
        .map_err(|error| error.to_string())?;
    let mut batch_stats = WatchBatchStats::default();
    let mut last_batch_flush = Instant::now();

    for event in initial_events {
        let creation_time_100ns = event
            .metadata
            .get("process_creation_time_100ns")
            .and_then(serde_json::Value::as_u64);
        if event
            .metadata
            .get("tree_membership_verified")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            process_events_unclassified = process_events_unclassified.saturating_add(1);
        }
        active.insert(
            event.process.pid,
            ActiveProcess {
                name: event.process.executable.clone(),
                parent_pid: event.process.parent_pid,
                depth: event
                    .metadata
                    .get("depth")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|depth| u32::try_from(depth).ok())
                    .unwrap_or(0),
                creation_time_100ns,
                tree_membership_verified: event
                    .metadata
                    .get("tree_membership_verified")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true),
            },
        );
        passport.observe(&event);
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "Process event sequence exhausted.".to_string())?;
    }

    println!("TraceFact process watch");
    println!();
    println!("  Root process:    {application}");
    println!("  Root PID:        {pid}");
    println!("  Processes seen:  {}", active.len());
    println!("  Saved locally:   yes");
    println!("  Database:        {}", database_path.display());
    println!("  Run ID:          {run_id}");
    println!();
    match duration_seconds {
        Some(seconds) => println!(
            "Watching process starts, exits, and TCP connection metadata for {seconds} seconds."
        ),
        None => println!(
            "Watching process starts, exits, and TCP connection metadata. Press Ctrl+C to stop."
        ),
    }
    let watch_started = Instant::now();

    let mut process_event_queue_stopped = false;
    let mut stop_reason: Option<&'static str> = None;
    let mut network_error = None;

    let watch_result = (|| -> Result<(), String> {
        let network_receiver = network_watcher.receiver();

        'watch: loop {
            if duration_seconds
                .is_some_and(|seconds| watch_started.elapsed() >= Duration::from_secs(seconds))
            {
                stop_reason = Some("duration elapsed");
                stop_requested.store(true, Ordering::SeqCst);
            }

            while pending_process_exits
                .front()
                .is_some_and(|(queued_at, _)| queued_at.elapsed() >= PROCESS_EXIT_REORDER_WINDOW)
            {
                let Some((_, event)) = pending_process_exits.pop_front() else {
                    break;
                };
                let Some(event_time_100ns) = event.time_created_100ns else {
                    process_events_unclassified = process_events_unclassified.saturating_add(1);
                    continue;
                };
                if ambiguous_process_pids.contains(&event.process_id)
                    || watcher.dropped_start_fence(event.process_id).is_some()
                {
                    process_events_unclassified = process_events_unclassified.saturating_add(1);
                    continue;
                }
                if let Some(live_created) = process_creation_time_100ns(event.process_id) {
                    if newer_live_generation_blocks_exit(
                        &active,
                        &retired_processes,
                        event.process_id,
                        live_created,
                        event_time_100ns,
                    ) {
                        record_process_start_fence(
                            &mut process_start_fences,
                            event.process_id,
                            live_created,
                        )?;
                        process_events_unclassified = process_events_unclassified.saturating_add(1);
                        continue;
                    }
                } else {
                    match process_pid_is_present(event.process_id) {
                        Ok(false) => {}
                        Ok(true) | Err(_) => {
                            mark_process_identity_ambiguous(
                                &mut ambiguous_process_pids,
                                event.process_id,
                            )?;
                            process_events_unclassified =
                                process_events_unclassified.saturating_add(1);
                            continue;
                        }
                    }
                }
                let Some(timestamp_ms) = filetime_to_unix_ms(event_time_100ns) else {
                    process_events_unclassified = process_events_unclassified.saturating_add(1);
                    continue;
                };
                let Some((previous, from_retired_generation)) = reconcile_process_exit(
                    &mut active,
                    &mut retired_processes,
                    event.process_id,
                    &event.process_name,
                    event_time_100ns,
                    &process_start_fences,
                ) else {
                    process_events_unclassified = process_events_unclassified.saturating_add(1);
                    continue;
                };
                if !retired_processes
                    .iter()
                    .any(|(retired_pid, _)| *retired_pid == event.process_id)
                {
                    process_start_fences.remove(&event.process_id);
                }
                note_process_instance_exit(
                    &mut flow_targets,
                    event.process_id,
                    previous.creation_time_100ns,
                    event_time_100ns,
                );
                let next_sequence = sequence
                    .checked_add(1)
                    .ok_or_else(|| "Process event sequence exhausted.".to_string())?;
                let relationship = if event.process_id == pid {
                    "root"
                } else {
                    "child"
                };
                let runtime_event = build_process_exit_event(
                    &run_id,
                    next_sequence,
                    pid,
                    timestamp_ms,
                    &event,
                    previous.depth,
                    relationship,
                    previous.creation_time_100ns,
                    previous.tree_membership_verified,
                );
                sequence = next_sequence;
                enqueue_watch_event(
                    &mut connection,
                    &run_id,
                    &mut event_batch,
                    runtime_event,
                    &mut passport,
                    &mut batch_stats,
                )?;
                if from_retired_generation {
                    reconciled_pid_reuse_events = reconciled_pid_reuse_events.saturating_add(1);
                }
                println!(
                    "  - process exited: {} (PID {}, exit status {})",
                    event.process_name, event.process_id, event.exit_status
                );
                if event.process_id == pid
                    && previous.creation_time_100ns == Some(root_creation_time_100ns)
                {
                    stop_reason = Some("root process exited");
                    break 'watch;
                }
            }

            if last_batch_flush.elapsed() >= WATCH_EVENT_BATCH_FLUSH_INTERVAL {
                flush_watch_event_batch(
                    &mut connection,
                    &run_id,
                    &mut event_batch,
                    &mut passport,
                    &mut batch_stats,
                )?;
                last_batch_flush = Instant::now();
            }

            loop {
                match control_receiver.try_recv() {
                    Ok(ProcessWatchControl::Ready(_)) => {}
                    Ok(ProcessWatchControl::Error(message)) => {
                        network_error = Some(message);
                        stop_reason = Some("process observer stopped");
                        break 'watch;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        network_error =
                            Some("Windows process control channel disconnected.".to_string());
                        stop_reason = Some("process observer disconnected");
                        break 'watch;
                    }
                }
            }

            if let Some(message) = drain_network_queue(
                network_receiver,
                true,
                pid,
                root_creation_time_100ns,
                &run_id,
                &active,
                &process_start_fences,
                &mut ignored_pids_until,
                &mut unresolved_pids_until,
                &mut flow_targets,
                &mut event_batch,
                &mut connection,
                &mut passport,
                &mut sequence,
                &mut batch_stats,
                &mut network_events_filtered,
                &mut network_attribution_failures,
                &mut first_attribution_error,
            )? {
                network_error = Some(message);
                stop_reason = Some("network observer stopped");
                break 'watch;
            }

            let incoming = if stop_requested.load(Ordering::SeqCst) {
                if !process_event_queue_stopped {
                    watcher.stop_event_collection();
                    process_event_queue_stopped = true;
                }
                match receiver.try_recv() {
                    Ok(event) => Some(event),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                    | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        if let Some((queued_at, _)) = pending_process_exits.front() {
                            let remaining =
                                PROCESS_EXIT_REORDER_WINDOW.saturating_sub(queued_at.elapsed());
                            if !remaining.is_zero() {
                                std::thread::sleep(remaining);
                            }
                            continue 'watch;
                        }
                        None
                    }
                }
            } else {
                match receiver.recv_timeout(Duration::from_millis(250)) {
                    Ok(event) => Some(event),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue 'watch,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("Windows process event watchers disconnected.".to_string());
                    }
                }
            };

            let Some(event) = incoming else {
                break 'watch;
            };

            match event {
                ProcessWatchEvent::Start(event) => {
                    let pid_tracked =
                        process_pid_is_tracked(&active, &retired_processes, event.process_id);
                    let parent_tracked = process_pid_is_tracked(
                        &active,
                        &retired_processes,
                        event.parent_process_id,
                    );
                    let relevant = pid_tracked || parent_tracked;

                    let Some(event_time_100ns) = event.time_created_100ns else {
                        if relevant {
                            if pid_tracked {
                                mark_process_identity_ambiguous(
                                    &mut ambiguous_process_pids,
                                    event.process_id,
                                )?;
                            }
                            process_events_unclassified =
                                process_events_unclassified.saturating_add(1);
                        }
                        continue 'watch;
                    };
                    let Some(created_at_100ns) = process_creation_time_100ns(event.process_id)
                    else {
                        if relevant {
                            if pid_tracked {
                                mark_process_identity_ambiguous(
                                    &mut ambiguous_process_pids,
                                    event.process_id,
                                )?;
                            }
                            process_events_unclassified =
                                process_events_unclassified.saturating_add(1);
                        }
                        continue 'watch;
                    };
                    if created_at_100ns > event_time_100ns {
                        // The currently visible process is newer than this WMI
                        // notification, so the event cannot identify its generation.
                        if relevant {
                            if pid_tracked {
                                mark_process_identity_ambiguous(
                                    &mut ambiguous_process_pids,
                                    event.process_id,
                                )?;
                            }
                            process_events_unclassified =
                                process_events_unclassified.saturating_add(1);
                        }
                        if pid_tracked {
                            reconciled_pid_reuse_events =
                                reconciled_pid_reuse_events.saturating_add(1);
                        }
                        continue 'watch;
                    }
                    if event.process_id == pid {
                        if created_at_100ns != root_creation_time_100ns {
                            record_process_start_fence(
                                &mut process_start_fences,
                                event.process_id,
                                created_at_100ns,
                            )?;
                            process_events_unclassified =
                                process_events_unclassified.saturating_add(1);
                        }
                        continue 'watch;
                    }

                    let active_parent_depth = active
                        .get(&event.parent_process_id)
                        .filter(|parent| {
                            parent.tree_membership_verified
                                && parent.creation_time_100ns.is_some_and(|parent_created| {
                                    parent_created < created_at_100ns
                                        && process_creation_time_100ns(event.parent_process_id)
                                            == Some(parent_created)
                                })
                        })
                        .map(|parent| parent.depth.saturating_add(1));

                    let depth = if let Some(depth) = active_parent_depth {
                        Some(depth)
                    } else {
                        match collectors::windows_process::identify_process_in_tree_for_instance(
                            pid,
                            root_creation_time_100ns,
                            event.process_id,
                        ) {
                            Ok(Some(member))
                                if member.creation_time_100ns == Some(created_at_100ns)
                                    && member.parent_pid == Some(event.parent_process_id)
                                    && member.tree_membership_verified =>
                            {
                                Some(member.depth)
                            }
                            Ok(None) => {
                                // The new generation is verified but outside the selected tree.
                                if pid_tracked {
                                    record_process_start_fence(
                                        &mut process_start_fences,
                                        event.process_id,
                                        created_at_100ns,
                                    )?;
                                    process_events_unclassified =
                                        process_events_unclassified.saturating_add(1);
                                }
                                continue 'watch;
                            }
                            Ok(Some(_)) | Err(_) => {
                                if relevant {
                                    if pid_tracked {
                                        mark_process_identity_ambiguous(
                                            &mut ambiguous_process_pids,
                                            event.process_id,
                                        )?;
                                    }
                                    process_events_unclassified =
                                        process_events_unclassified.saturating_add(1);
                                }
                                continue 'watch;
                            }
                        }
                    };

                    let Some(depth) = depth else {
                        continue 'watch;
                    };

                    if let Some(previous) = active.get(&event.process_id).cloned() {
                        if previous.creation_time_100ns == Some(created_at_100ns) {
                            active.insert(
                                event.process_id,
                                ActiveProcess {
                                    name: event.process_name.clone(),
                                    depth,
                                    parent_pid: Some(event.parent_process_id)
                                        .filter(|parent| *parent != 0),
                                    creation_time_100ns: Some(created_at_100ns),
                                    tree_membership_verified: true,
                                },
                            );
                            if retired_processes
                                .iter()
                                .any(|(retired_pid, _)| *retired_pid == event.process_id)
                            {
                                record_process_start_fence(
                                    &mut process_start_fences,
                                    event.process_id,
                                    created_at_100ns,
                                )?;
                            }
                            continue 'watch;
                        }
                        if previous
                            .creation_time_100ns
                            .is_some_and(|previous_created| previous_created > created_at_100ns)
                        {
                            // An older Start notification arrived after the newer
                            // generation was already tracked; it is stale, not a
                            // newly reconciled PID reuse.
                            process_events_unclassified =
                                process_events_unclassified.saturating_add(1);
                            continue 'watch;
                        }
                        if retired_processes.len() >= RETIRED_PROCESS_INSTANCE_LIMIT {
                            retired_processes.pop_front();
                            retired_process_instances_evicted =
                                retired_process_instances_evicted.saturating_add(1);
                            process_events_unclassified =
                                process_events_unclassified.saturating_add(1);
                        }
                        if previous
                            .creation_time_100ns
                            .is_some_and(|previous_created| previous_created < created_at_100ns)
                        {
                            reconciled_pid_reuse_events =
                                reconciled_pid_reuse_events.saturating_add(1);
                        }
                        retired_processes.push_back((event.process_id, previous));
                    }
                    if retired_processes
                        .iter()
                        .any(|(retired_pid, _)| *retired_pid == event.process_id)
                    {
                        record_process_start_fence(
                            &mut process_start_fences,
                            event.process_id,
                            created_at_100ns,
                        )?;
                    }

                    let Some(timestamp_ms) = filetime_to_unix_ms(event_time_100ns) else {
                        process_events_unclassified = process_events_unclassified.saturating_add(1);
                        continue 'watch;
                    };
                    let next_sequence = sequence
                        .checked_add(1)
                        .ok_or_else(|| "Process event sequence exhausted.".to_string())?;
                    let runtime_event = build_process_lifecycle_event(
                        &run_id,
                        next_sequence,
                        pid,
                        timestamp_ms,
                        &event,
                        depth,
                        Some(created_at_100ns),
                    );
                    sequence = next_sequence;
                    enqueue_watch_event(
                        &mut connection,
                        &run_id,
                        &mut event_batch,
                        runtime_event,
                        &mut passport,
                        &mut batch_stats,
                    )?;
                    active.insert(
                        event.process_id,
                        ActiveProcess {
                            name: event.process_name.clone(),
                            depth,
                            parent_pid: Some(event.parent_process_id).filter(|parent| *parent != 0),
                            creation_time_100ns: Some(created_at_100ns),
                            tree_membership_verified: true,
                        },
                    );

                    println!(
                        "  + process started: {} (PID {}, depth {})",
                        event.process_name, event.process_id, depth
                    );
                }
                ProcessWatchEvent::Exit(event) => {
                    let tracked_pid =
                        process_pid_is_tracked(&active, &retired_processes, event.process_id);
                    let tracked_parent = process_pid_is_tracked(
                        &active,
                        &retired_processes,
                        event.parent_process_id,
                    );
                    let has_reconciliation_history = process_start_fences
                        .contains_key(&event.process_id)
                        || watcher.has_dropped_start_fence(event.process_id);
                    if !tracked_pid && !tracked_parent && !has_reconciliation_history {
                        continue 'watch;
                    }
                    if pending_process_exits.len() >= PENDING_PROCESS_EXIT_LIMIT {
                        pending_process_exits.pop_front();
                        process_events_unclassified = process_events_unclassified.saturating_add(1);
                    }
                    pending_process_exits.push_back((Instant::now(), event));
                }
            }
        }

        Ok(())
    })();

    if let Err(message) = watch_result {
        stop_reason = Some("watch interrupted by error");
        match &mut network_error {
            Some(existing) if existing != &message => {
                existing.push_str("; additional watch error: ");
                existing.push_str(&message);
            }
            Some(_) => {}
            None => network_error = Some(message),
        }
    }
    process_events_unclassified =
        process_events_unclassified.saturating_add(pending_process_exits.len());
    pending_process_exits.clear();

    let process_event_drops = watcher.stop_event_collection();
    let process_events_queued_at_stop = receiver.try_iter().count();

    if let Err(error) = network_watcher.stop() {
        if network_error.is_none() {
            network_error = Some(error.to_string());
        }
    }

    match drain_network_queue(
        network_watcher.receiver(),
        false,
        pid,
        root_creation_time_100ns,
        &run_id,
        &active,
        &process_start_fences,
        &mut ignored_pids_until,
        &mut unresolved_pids_until,
        &mut flow_targets,
        &mut event_batch,
        &mut connection,
        &mut passport,
        &mut sequence,
        &mut batch_stats,
        &mut network_events_filtered,
        &mut network_attribution_failures,
        &mut first_attribution_error,
    ) {
        Ok(Some(message)) => {
            if network_error.is_none() {
                network_error = Some(message);
            }
        }
        Ok(None) => {}
        Err(message) => {
            if network_error.is_none() {
                network_error = Some(format!("Could not fully drain network events: {message}"));
            }
        }
    }

    if let Err(message) = flush_watch_event_batch_with_retry(
        &mut connection,
        &run_id,
        &mut event_batch,
        &mut passport,
        &mut batch_stats,
    ) {
        if network_error.is_none() {
            network_error = Some(message);
        }
    }
    let process_events_not_persisted_at_stop = process_events_queued_at_stop
        .saturating_add(event_batch.pending_count_for_source("windows_process_watch"));
    let network_events_pending_at_stop =
        event_batch.pending_count_for_source("windows_network_watch");

    let network_diagnostics = network_watcher.diagnostics();
    if network_error.is_none() {
        network_error = network_diagnostics.stream_error.clone();
    }

    let stop_reason = stop_reason.unwrap_or("stopped by user");
    let ended_at_ms = current_unix_ms()?;
    let queue_dropped_events = network_watcher.dropped_events();
    let network_events_accounted = batch_stats
        .network_events_saved
        .saturating_add(network_events_filtered)
        .saturating_add(network_attribution_failures);
    let network_coverage_complete = queue_dropped_events == 0
        && network_diagnostics.incomplete_tcp_events == 0
        && network_attribution_failures == 0
        && network_events_accounted == network_diagnostics.observations_enqueued
        && network_events_pending_at_stop == 0
        && network_error.is_none();
    if event_batch.is_empty() {
        let network_summary_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "Network event sequence exhausted.".to_string())?;
        let network_summary = model::RuntimeEvent {
            id: run_event_id(&run_id, network_summary_sequence),
            timestamp_ms: ended_at_ms,
            event_type: model::EventType::NetworkWatchSummary,
            process: model::ProcessIdentity {
                pid,
                executable: application.clone(),
                command_line: None,
                parent_pid: None,
            },
            subject: "watch_summary".to_string(),
            target: None,
            metadata: serde_json::json!({
                "root_pid": pid,
                "root_process_instance_id": collectors::windows_process::process_instance_id(pid, Some(root_creation_time_100ns)),
                "raw_events_seen": network_diagnostics.raw_events_seen,
                "tcp_events_decoded": network_diagnostics.tcp_events_decoded,
                "other_events_decoded": network_diagnostics.other_events_decoded,
                "unsupported_tcp_operations": network_diagnostics.unsupported_tcp_operations,
                "incomplete_tcp_events": network_diagnostics.incomplete_tcp_events,
                "observations_enqueued": network_diagnostics.observations_enqueued,
                "events_saved": batch_stats.network_events_saved,
                "events_filtered_outside_process_tree": network_events_filtered,
                "events_with_unverified_attribution": network_attribution_failures,
                "queue_dropped_events": queue_dropped_events,
                "events_pending_at_stop": network_events_pending_at_stop,
                "stream_error_present": network_error.is_some(),
                "batch_capacity": storage::batch::DEFAULT_EVENT_BATCH_SIZE,
                "batch_flush_interval_ms": WATCH_EVENT_BATCH_FLUSH_INTERVAL.as_millis(),
                "coverage_basis": "TraceFact queue and persistence accounting; not a guarantee of complete OS-level event delivery",
                "coverage_complete": network_coverage_complete
            }),
            source: "windows_network_watch".to_string(),
            sensitivity: model::Sensitivity::SystemMetadata,
        };
        sequence = network_summary_sequence;
        enqueue_watch_event(
            &mut connection,
            &run_id,
            &mut event_batch,
            network_summary,
            &mut passport,
            &mut batch_stats,
        )?;

        let summary_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "Process event sequence exhausted.".to_string())?;
        let process_summary = build_process_watch_summary_event(
            &run_id,
            summary_sequence,
            pid,
            root_creation_time_100ns,
            ended_at_ms,
            process_event_drops,
            process_events_not_persisted_at_stop,
            process_events_unclassified,
            reconciled_pid_reuse_events,
            retired_process_instances_evicted,
        );
        sequence = summary_sequence;
        enqueue_watch_event(
            &mut connection,
            &run_id,
            &mut event_batch,
            process_summary,
            &mut passport,
            &mut batch_stats,
        )?;

        if let Err(message) = flush_watch_event_batch_with_retry(
            &mut connection,
            &run_id,
            &mut event_batch,
            &mut passport,
            &mut batch_stats,
        ) {
            if network_error.is_none() {
                network_error = Some(message);
            }
        }
    } else if network_error.is_none() {
        network_error = Some(format!(
            "{} events remained buffered after the final flush attempt.",
            event_batch.len()
        ));
    }

    let terminal_status = if network_error.is_some() {
        "failed"
    } else if stop_reason == "root process exited" || stop_reason == "duration elapsed" {
        "completed"
    } else {
        "interrupted"
    };
    let final_passport = passport.finish(&run_id, ended_at_ms, &application);
    storage::finish_run_with_status(
        &mut connection,
        &run_id,
        ended_at_ms,
        &final_passport,
        terminal_status,
    )
    .map_err(|error| format!("Could not finalize run {run_id}: {error}"))?;

    println!();
    println!("Watch finished: {stop_reason}");
    println!("  Status:               {terminal_status}");
    println!("  Event sequence reached: {sequence}");
    println!(
        "  Network events committed: {}",
        batch_stats.network_events_saved
    );
    println!("  Network events filtered: {network_events_filtered}");
    println!("  Network events with unverified attribution: {network_attribution_failures}");
    if let Some(message) = &first_attribution_error {
        println!("  First attribution error: {message}");
    }
    println!(
        "  Network queue drops:  {}",
        network_watcher.dropped_events()
    );
    println!("  Process queue capacity: {}", PROCESS_EVENT_QUEUE_CAPACITY);
    println!(
        "  Process start events dropped: {}",
        process_event_drops.start_events
    );
    println!(
        "  Process exit events dropped:  {}",
        process_event_drops.exit_events
    );
    println!(
        "  Process events not persisted: {}",
        process_events_not_persisted_at_stop
    );
    println!("  Active at stop:       {}", active.len());

    if batch_stats.network_events_saved == 0 {
        println!();
        println!("Network collector diagnostics");
        println!(
            "  ETW records received:       {}",
            network_diagnostics.raw_events_seen
        );
        println!(
            "  TCP records decoded:        {}",
            network_diagnostics.tcp_events_decoded
        );
        println!(
            "  Other records decoded:      {}",
            network_diagnostics.other_events_decoded
        );
        println!(
            "  Unsupported TCP operations: {}",
            network_diagnostics.unsupported_tcp_operations
        );
        println!(
            "  Incomplete TCP records:     {}",
            network_diagnostics.incomplete_tcp_events
        );
        println!(
            "  TCP observations queued:    {}",
            network_diagnostics.observations_enqueued
        );

        if !network_diagnostics.event_shapes.is_empty() {
            println!("  ETW event shapes:");
            for (shape, count) in &network_diagnostics.event_shapes {
                println!("    {count:>6}  {shape}");
            }
            if network_diagnostics.additional_shape_event_count > 0 {
                println!(
                    "    Records from additional event shapes: {}",
                    network_diagnostics.additional_shape_event_count
                );
            }
        }

        if !network_diagnostics.raw_event_samples.is_empty() {
            println!("  Raw record samples:");
            for sample in &network_diagnostics.raw_event_samples {
                println!("    {sample}");
            }
        }

        if !network_diagnostics.tcp_event_samples.is_empty() {
            println!("  Decoded TCP samples:");
            for sample in &network_diagnostics.tcp_event_samples {
                println!("    {sample}");
            }
        }
    }
    println!("  Run ID:               {run_id}");
    println!("  Passport ID:          {}", final_passport.passport_id);

    if let Some(message) = network_error {
        return Err(message);
    }

    Ok(())
}

fn current_unix_ms() -> Result<i64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("System clock is before the Unix epoch: {error}"))?
        .as_millis()
        .try_into()
        .map_err(|_| "Timestamp is outside the supported range.".to_string())
}

#[cfg(windows)]
fn new_run_identity(prefix: &str, owner_pid: Option<u32>) -> Result<(i64, String), String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("System clock is before the Unix epoch: {error}"))?;
    let started_at_ms = i64::try_from(now.as_millis())
        .map_err(|_| "Timestamp is outside the supported range.".to_string())?;
    let sub_millisecond = now.subsec_nanos() % 1_000_000;
    let sequence = RUN_ID_SEQUENCE.fetch_add(1, AtomicOrdering::Relaxed);
    let process_id = std::process::id();

    let run_id = match owner_pid {
        Some(owner_pid) => format!(
            "{prefix}-{started_at_ms}-{sub_millisecond}-{owner_pid}-{process_id}-{sequence}"
        ),
        None => format!("{prefix}-{started_at_ms}-{sub_millisecond}-{process_id}-{sequence}"),
    };

    Ok((started_at_ms, run_id))
}

fn run_event_id(run_id: &str, sequence: u64) -> String {
    format!("{run_id}-event-{sequence}")
}

fn parse_watch_args(args: &[String]) -> Result<(u32, Option<u64>), String> {
    match args {
        [value] => Ok((parse_pid(value)?, None)),
        [value, flag, duration] if flag == "--duration" => {
            Ok((parse_pid(value)?, Some(parse_duration(duration)?)))
        }
        _ => Err("Usage: tracefact watch <pid> [--duration <seconds>]".to_string()),
    }
}

#[cfg(windows)]
fn filesystem_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(windows)]
fn filesystem_snapshot_event(
    run_id: &str,
    started_at_ms: i64,
    sequence: u64,
    root: &std::path::Path,
    entry: &collectors::windows_filesystem::InventoryEntry,
) -> model::RuntimeEvent {
    model::RuntimeEvent {
        id: run_event_id(run_id, sequence),
        timestamp_ms: started_at_ms,
        event_type: model::EventType::FileObserved,
        process: model::ProcessIdentity {
            // notify does not identify the process behind a path change. PID 0
            // marks process attribution as unavailable.
            pid: 0,
            executable: "filesystem-observer".to_string(),
            command_line: None,
            parent_pid: None,
        },
        subject: "present_at_start".to_string(),
        target: Some(entry.relative_path.clone()),
        metadata: serde_json::json!({
            "operation": "present_at_start",
            "entry_kind": entry.entry_kind,
            "watch_root": root.to_string_lossy(),
            "process_attribution": "not_available"
        }),
        source: "windows_filesystem_snapshot".to_string(),
        sensitivity: model::Sensitivity::PotentiallySensitive,
    }
}

#[cfg(windows)]
fn filesystem_inventory_summary_event(
    run_id: &str,
    started_at_ms: i64,
    sequence: u64,
    root: &std::path::Path,
    inventory: &collectors::windows_filesystem::InitialInventory,
) -> model::RuntimeEvent {
    model::RuntimeEvent {
        id: run_event_id(run_id, sequence),
        timestamp_ms: started_at_ms,
        event_type: model::EventType::FileObserved,
        process: model::ProcessIdentity {
            pid: 0,
            executable: "filesystem-observer".to_string(),
            command_line: None,
            parent_pid: None,
        },
        subject: "inventory_summary".to_string(),
        target: None,
        metadata: serde_json::json!({
            "operation": "inventory_summary",
            "watch_root": root.to_string_lossy(),
            "initial_inventory_entries": inventory.entries.len(),
            "initial_inventory_truncated": inventory.truncated,
            "initial_inventory_unreadable": inventory.unreadable_entries,
            "maximum_initial_inventory_entries": collectors::windows_filesystem::MAX_INITIAL_INVENTORY_ENTRIES,
            "process_attribution": "not_available"
        }),
        source: "windows_filesystem_snapshot".to_string(),
        sensitivity: model::Sensitivity::SystemMetadata,
    }
}

#[cfg(windows)]
fn filesystem_change_event(
    run_id: &str,
    sequence: u64,
    root: &std::path::Path,
    observation: collectors::windows_filesystem::FileSystemObservation,
) -> model::RuntimeEvent {
    model::RuntimeEvent {
        id: run_event_id(run_id, sequence),
        timestamp_ms: filesystem_now_ms(),
        event_type: model::EventType::FileChange,
        process: model::ProcessIdentity {
            pid: 0,
            executable: "filesystem-observer".to_string(),
            command_line: None,
            parent_pid: None,
        },
        subject: observation.operation.to_string(),
        target: Some(observation.path),
        metadata: serde_json::json!({
            "operation": observation.operation,
            "related_path": observation.related_path,
            "watch_root": root.to_string_lossy(),
            "entry_kind": observation.entry_kind,
            "process_attribution": "not_available"
        }),
        source: "windows_filesystem_watch".to_string(),
        sensitivity: model::Sensitivity::PotentiallySensitive,
    }
}

#[cfg(windows)]
fn filesystem_watch_summary_event(
    run_id: &str,
    sequence: u64,
    root: &std::path::Path,
    inventory: &collectors::windows_filesystem::InitialInventory,
    dropped_events: usize,
    unprocessed_events_at_stop: usize,
    notification_error_present: bool,
    filesystem_coverage_requires_review: bool,
) -> model::RuntimeEvent {
    model::RuntimeEvent {
        id: run_event_id(run_id, sequence),
        timestamp_ms: filesystem_now_ms(),
        event_type: model::EventType::FileChange,
        process: model::ProcessIdentity {
            pid: 0,
            executable: "filesystem-observer".to_string(),
            command_line: None,
            parent_pid: None,
        },
        subject: "watch_summary".to_string(),
        target: None,
        metadata: serde_json::json!({
            "operation": "watch_summary",
            "watch_root": root.to_string_lossy(),
            "notification_queue_dropped": dropped_events,
            "unprocessed_notifications_at_stop": unprocessed_events_at_stop,
            "notification_error_present": notification_error_present,
            "filesystem_coverage_requires_review": filesystem_coverage_requires_review,
            "initial_inventory_entries": inventory.entries.len(),
            "initial_inventory_truncated": inventory.truncated,
            "initial_inventory_unreadable": inventory.unreadable_entries,
            "maximum_initial_inventory_entries": collectors::windows_filesystem::MAX_INITIAL_INVENTORY_ENTRIES,
            "process_attribution": "not_available"
        }),
        source: "windows_filesystem_watch".to_string(),
        sensitivity: model::Sensitivity::SystemMetadata,
    }
}

#[cfg(windows)]
fn filesystem_notification_gap_event(
    run_id: &str,
    sequence: u64,
    root: &std::path::Path,
    notify_event: &notify::Event,
) -> model::RuntimeEvent {
    let relative_paths: Vec<String> = notify_event
        .paths
        .iter()
        .filter_map(|path| path.strip_prefix(root).ok())
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect();
    model::RuntimeEvent {
        id: run_event_id(run_id, sequence),
        timestamp_ms: filesystem_now_ms(),
        event_type: model::EventType::FileChange,
        process: model::ProcessIdentity {
            pid: 0,
            executable: "filesystem-observer".to_string(),
            command_line: None,
            parent_pid: None,
        },
        subject: "coverage_gap".to_string(),
        target: None,
        metadata: serde_json::json!({
            "operation": "coverage_gap",
            "event_kind": format!("{:?}", notify_event.kind),
            "reported_relative_paths": relative_paths,
            "watch_root": root.to_string_lossy(),
            "process_attribution": "not_available",
            "reason": "The notification backend reported an unclassified or rescan event. Individual path changes are unavailable."
        }),
        source: "windows_filesystem_watch".to_string(),
        sensitivity: model::Sensitivity::SystemMetadata,
    }
}

#[cfg(windows)]
fn persist_filesystem_notification(
    notify_event: &notify::Event,
    root: &std::path::Path,
    run_id: &str,
    started_at_ms: i64,
    connection: &mut rusqlite::Connection,
    event_batch: &mut storage::batch::EventBatch,
    passport: &mut analysis::PassportAccumulator,
    sequence: &mut u64,
    batch_stats: &mut WatchBatchStats,
    filesystem_coverage_requires_review: &mut bool,
) -> Result<usize, String> {
    let mut saved = 0_usize;
    if matches!(
        &notify_event.kind,
        notify::EventKind::Any | notify::EventKind::Other
    ) {
        // notify may send Other/Rescan when the backend cannot enumerate
        // individual changes. Store the gap and flag the run for comparison.
        *filesystem_coverage_requires_review = true;
        let gap_event = filesystem_notification_gap_event(run_id, *sequence, root, notify_event);
        *sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "Filesystem event sequence exhausted.".to_string())?;
        enqueue_watch_event(
            connection,
            run_id,
            event_batch,
            gap_event,
            passport,
            batch_stats,
        )?;
        saved = saved.saturating_add(1);
    }
    let observations = collectors::windows_filesystem::observations_from_event(notify_event, root);
    for observation in observations {
        // Windows may send rename-from and rename-to as separate notifications.
        // The Passport accumulator applies them in order. A single-path rename
        // remains ambiguous and marks filesystem coverage for review.
        let rename_is_ambiguous = observation.operation == "renamed";
        let directory_may_have_descendants =
            matches!(observation.operation, "created" | "renamed_to")
                && !matches!(observation.entry_kind, "file" | "symlink");
        if rename_is_ambiguous || directory_may_have_descendants {
            // A directory move or create may affect descendants that the backend
            // does not report individually. A single-path rename may omit one path.
            // Retain the event, but do not treat the file diff as complete.
            *filesystem_coverage_requires_review = true;
        }
        let event = filesystem_change_event(run_id, *sequence, root, observation);
        *sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "Filesystem event sequence exhausted.".to_string())?;
        enqueue_watch_event(
            connection,
            run_id,
            event_batch,
            event,
            passport,
            batch_stats,
        )?;
        saved = saved.saturating_add(1);
    }
    Ok(saved)
}

#[cfg(windows)]
fn run_watch_files(directory: &str, duration_seconds: Option<u64>) -> Result<(), String> {
    use collectors::windows_filesystem::{
        initial_inventory, FileSystemWatchMessage, WindowsFileSystemEventWatcher,
    };
    use std::sync::mpsc::TryRecvError;

    if duration_seconds == Some(0) {
        return Err("The watch duration must be greater than zero seconds.".to_string());
    }

    let root = std::fs::canonicalize(directory)
        .map_err(|error| format!("Could not resolve directory '{}': {error}", directory))?;
    if !root.is_dir() {
        return Err(format!(
            "Selected path is not a directory: {}",
            root.display()
        ));
    }

    let stop_requested = Arc::new(AtomicBool::new(false));
    let stop_handler = Arc::clone(&stop_requested);
    ctrlc::set_handler(move || {
        stop_handler.store(true, Ordering::SeqCst);
    })
    .map_err(|error| format!("Ctrl+C handler setup: {error}"))?;

    // Start notifications before inventory. Events raised during the scan
    // can then wait in the watcher queue.
    let mut watcher =
        WindowsFileSystemEventWatcher::start(&root).map_err(|error| error.to_string())?;
    let receiver = watcher
        .take_receiver()
        .ok_or_else(|| "Filesystem watcher receiver was already taken.".to_string())?;
    let inventory = initial_inventory(&root);
    let (started_at_ms, run_id) = new_run_identity("filesystem", Some(std::process::id()))?;
    let application = format!("directory:{}", root.display());

    let mut initial_events = Vec::with_capacity(inventory.entries.len().saturating_add(1));
    let mut sequence = 0_u64;
    for entry in &inventory.entries {
        let event = filesystem_snapshot_event(&run_id, started_at_ms, sequence, &root, entry);
        initial_events.push(event);
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "Filesystem event sequence exhausted.".to_string())?;
    }
    let inventory_summary =
        filesystem_inventory_summary_event(&run_id, started_at_ms, sequence, &root, &inventory);
    initial_events.push(inventory_summary);
    sequence = sequence
        .checked_add(1)
        .ok_or_else(|| "Filesystem event sequence exhausted.".to_string())?;

    let (mut connection, database_path) =
        storage::open_default().map_err(|error| error.to_string())?;
    let initial_snapshot = model::RuntimeSnapshot {
        schema_version: "0.1".to_string(),
        snapshot_id: run_id.clone(),
        application: application.clone(),
        started_at_ms,
        ended_at_ms: None,
        events: Vec::new(),
    };
    let mut passport = analysis::PassportAccumulator::default();
    for event in &initial_events {
        passport.observe(event);
    }
    let initial_passport = passport
        .clone()
        .finish(&run_id, started_at_ms, &application);
    storage::begin_run_with_events(
        &mut connection,
        &initial_snapshot,
        &initial_passport,
        &initial_events,
    )
    .map_err(|error| format!("Could not begin filesystem watch run: {error}"))?;

    println!("TraceFact selected-directory watch");
    println!();
    println!("  Directory:                 {}", root.display());
    println!("  Includes subdirectories:   yes");
    println!("  Initial entries recorded:  {}", inventory.entries.len());
    println!("  Initial inventory capped:  {}", inventory.truncated);
    println!(
        "  Inventory read errors:    {}",
        inventory.unreadable_entries
    );
    println!("  Process attribution:      unavailable");
    println!("  File contents captured:   no");
    println!("  Database:                 {}", database_path.display());
    println!("  Run ID:                   {run_id}");
    match duration_seconds {
        Some(seconds) => println!("  Duration:                 {seconds} seconds"),
        None => println!("  Duration:                 until Ctrl+C"),
    }
    println!();
    println!("Recording file create, modify, rename, and remove events. Press Ctrl+C to stop.");

    let watch_started = std::time::Instant::now();
    let mut stop_reason: Option<&'static str> = None;
    let mut watch_error: Option<String> = None;
    let mut changes_queued = 0_u64;
    let mut filesystem_coverage_requires_review = false;
    let mut event_batch = storage::batch::EventBatch::new(storage::batch::DEFAULT_EVENT_BATCH_SIZE)
        .map_err(|error| error.to_string())?;
    let mut batch_stats = WatchBatchStats::default();
    let mut last_batch_flush = Instant::now();

    'watch: loop {
        if last_batch_flush.elapsed() >= WATCH_EVENT_BATCH_FLUSH_INTERVAL {
            if let Err(error) = flush_watch_event_batch(
                &mut connection,
                &run_id,
                &mut event_batch,
                &mut passport,
                &mut batch_stats,
            ) {
                watch_error = Some(error);
                stop_reason = Some("storage error while flushing event batch");
                break 'watch;
            }
            last_batch_flush = Instant::now();
        }

        if stop_requested.load(Ordering::SeqCst) {
            stop_reason = Some("stopped by user");
            break;
        }
        if let Some(seconds) = duration_seconds {
            if watch_started.elapsed() >= std::time::Duration::from_secs(seconds) {
                stop_reason = Some("duration elapsed");
                break;
            }
        }
        if let Some(error) = watcher.first_error() {
            watch_error = Some(error);
            stop_reason = Some("filesystem notification error");
            break;
        }

        match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(FileSystemWatchMessage::Event(notify_event)) => {
                match persist_filesystem_notification(
                    &notify_event,
                    &root,
                    &run_id,
                    started_at_ms,
                    &mut connection,
                    &mut event_batch,
                    &mut passport,
                    &mut sequence,
                    &mut batch_stats,
                    &mut filesystem_coverage_requires_review,
                ) {
                    Ok(queued) => changes_queued = changes_queued.saturating_add(queued as u64),
                    Err(error) => {
                        watch_error = Some(error);
                        stop_reason = Some("storage error");
                        break 'watch;
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                watch_error =
                    Some("Filesystem notification queue disconnected unexpectedly.".to_string());
                stop_reason = Some("notification queue disconnected");
                break;
            }
        }
    }

    watcher.stop();
    if watch_error.is_none() {
        watch_error = watcher.first_error();
        if watch_error.is_some() {
            stop_reason = Some("filesystem notification error");
        }
    }
    let dropped_events = watcher.dropped_events();

    // The native watcher has stopped. Drain callbacks already in the bounded
    // channel; no new notifications can enter after this point.
    loop {
        match receiver.try_recv() {
            Ok(FileSystemWatchMessage::Event(notify_event)) => {
                match persist_filesystem_notification(
                    &notify_event,
                    &root,
                    &run_id,
                    started_at_ms,
                    &mut connection,
                    &mut event_batch,
                    &mut passport,
                    &mut sequence,
                    &mut batch_stats,
                    &mut filesystem_coverage_requires_review,
                ) {
                    Ok(queued) => changes_queued = changes_queued.saturating_add(queued as u64),
                    Err(error) => {
                        if watch_error.is_none() {
                            watch_error = Some(error);
                            stop_reason = Some("storage error while draining queued events");
                        }
                        break;
                    }
                }
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
    let unprocessed_events_at_stop = receiver.try_iter().count();
    if unprocessed_events_at_stop > 0 {
        filesystem_coverage_requires_review = true;
        if watch_error.is_none() {
            watch_error = Some(format!(
                "{unprocessed_events_at_stop} filesystem notifications remained queued after the drain stopped."
            ));
            stop_reason = Some("filesystem notifications left unprocessed");
        }
    }

    if let Err(error) = flush_watch_event_batch_with_retry(
        &mut connection,
        &run_id,
        &mut event_batch,
        &mut passport,
        &mut batch_stats,
    ) {
        if watch_error.is_none() {
            watch_error = Some(error);
            stop_reason = Some("storage error during final batch flush");
        }
    }

    if event_batch.is_empty() {
        let summary_event = filesystem_watch_summary_event(
            &run_id,
            sequence,
            &root,
            &inventory,
            dropped_events,
            unprocessed_events_at_stop,
            watch_error.is_some(),
            filesystem_coverage_requires_review,
        );
        if let Err(error) = enqueue_watch_event(
            &mut connection,
            &run_id,
            &mut event_batch,
            summary_event,
            &mut passport,
            &mut batch_stats,
        ) {
            if watch_error.is_none() {
                watch_error = Some(format!(
                    "Could not queue filesystem coverage summary: {error}"
                ));
                stop_reason = Some("summary persistence error");
            }
        } else {
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| "Filesystem event sequence exhausted.".to_string())?;
            if let Err(error) = flush_watch_event_batch_with_retry(
                &mut connection,
                &run_id,
                &mut event_batch,
                &mut passport,
                &mut batch_stats,
            ) {
                if watch_error.is_none() {
                    watch_error = Some(error);
                    stop_reason = Some("summary persistence error");
                }
            }
        }
    } else if watch_error.is_none() {
        watch_error = Some(format!(
            "{} events remained buffered after the final flush attempt.",
            event_batch.len()
        ));
        stop_reason = Some("unflushed event batch");
    }

    let stop_reason = stop_reason.unwrap_or("stopped by user");
    let terminal_status = if watch_error.is_some() {
        "failed"
    } else if stop_reason == "duration elapsed" {
        "completed"
    } else {
        "interrupted"
    };
    let ended_at_ms = current_unix_ms()?;
    let final_passport = passport.finish(&run_id, ended_at_ms, &application);
    storage::finish_run_with_status(
        &mut connection,
        &run_id,
        ended_at_ms,
        &final_passport,
        terminal_status,
    )
    .map_err(|error| format!("Could not finalize filesystem run {run_id}: {error}"))?;

    println!();
    println!("Filesystem watch finished: {stop_reason}");
    println!("  Status:                 {terminal_status}");
    println!("  Initial entries:        {}", inventory.entries.len());
    println!("  Change observations queued: {changes_queued}");
    println!(
        "  Change observations committed: {}",
        batch_stats.filesystem_changes_saved
    );
    println!("  Event sequence reached: {sequence}");
    println!("  Notification queue drops: {dropped_events}");
    println!("  Initial inventory capped: {}", inventory.truncated);
    println!(
        "  Initial inventory errors: {}",
        inventory.unreadable_entries
    );
    if let Some(error) = &watch_error {
        eprintln!("  Collector/storage error: {error}");
    }
    println!("  Run ID:                 {run_id}");
    println!();
    println!("This collector cannot attribute file changes to a process. Review coverage before comparing this run.");

    if let Some(error) = watch_error {
        return Err(format!(
            "Filesystem watch run was finalized as failed: {error}"
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut arguments = env::args().skip(1);
    let command = arguments.next();
    let args: Vec<String> = arguments.collect();

    match command.as_deref() {
        None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") if args.is_empty() => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("doctor") if args.is_empty() => {
            println!("TraceFact doctor");
            println!("  Core:            CLI initialized");
            println!("  Storage design:  SQLite");
            let mut doctor_status = ExitCode::SUCCESS;
            println!("  Network:         TCP metadata in process watch mode");
            println!("  Filesystem:      selected directory tree watch on Windows");
            println!("  Loaded modules:  point-in-time Windows process snapshot");
            println!("  Payload capture: disabled");
            println!("  Telemetry:       disabled");
            println!("  AI:              optional / not required");
            match storage::open_default() {
                Ok((connection, database_path)) => {
                    match storage::storage_status(&connection, &database_path) {
                        Ok(status) => {
                            let mib = 1024.0 * 1024.0;
                            println!(
                                "  SQLite files:    {:.1} MiB",
                                status.database_bytes as f64 / mib
                            );
                            match status.database_limit_bytes {
                                Some(limit) => {
                                    println!("  Main DB limit:   {:.1} MiB", limit as f64 / mib)
                                }
                                None => println!("  Main DB limit:   disabled"),
                            }
                            if status.max_runs == 0 {
                                println!("  Run retention:   disabled");
                            } else {
                                println!("  Run retention:   {} runs", status.max_runs);
                            }
                            println!(
                                "  Runs stored:     {} ({} protected)",
                                status.run_count, status.protected_run_count
                            );
                            println!(
                                "  Space reserve:   {} bytes",
                                status.emergency_reserve_bytes
                            );
                            println!("  Database path:   {}", database_path.display());
                        }
                        Err(error) => {
                            doctor_status = ExitCode::FAILURE;
                            println!("  Storage status:  unavailable ({error})");
                        }
                    }
                }
                Err(error) => {
                    doctor_status = ExitCode::FAILURE;
                    println!("  Storage status:  unavailable ({error})");
                }
            }
            doctor_status
        }
        Some("demo") if args.is_empty() => {
            let passport = collectors::demo::build_demo_passport();
            match serde_json::to_string_pretty(&passport) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("TraceFact could not serialize the demo passport: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("watch") => match parse_watch_args(&args) {
            Ok((pid, duration_seconds)) => {
                #[cfg(windows)]
                {
                    match run_watch(pid, duration_seconds) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(error) => {
                            eprintln!("TraceFact could not watch process {pid}: {error}");
                            ExitCode::FAILURE
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = (pid, duration_seconds);
                    eprintln!("The Windows process watcher runs only on Windows.");
                    ExitCode::FAILURE
                }
            }
            Err(error) => {
                eprintln!("TraceFact could not watch process: {error}");
                ExitCode::FAILURE
            }
        },
        Some("watch-files") => match args.as_slice() {
            [directory] => {
                #[cfg(windows)]
                {
                    match run_watch_files(directory.as_str(), None) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(error) => {
                            eprintln!("TraceFact filesystem watch failed: {error}");
                            ExitCode::FAILURE
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = directory;
                    eprintln!("The selected-directory filesystem watcher runs only on Windows.");
                    ExitCode::FAILURE
                }
            }
            [directory, duration] => match parse_duration(duration) {
                Ok(seconds) => {
                    #[cfg(windows)]
                    {
                        match run_watch_files(directory.as_str(), Some(seconds)) {
                            Ok(()) => ExitCode::SUCCESS,
                            Err(error) => {
                                eprintln!("TraceFact filesystem watch failed: {error}");
                                ExitCode::FAILURE
                            }
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = (directory, seconds);
                        eprintln!(
                            "The selected-directory filesystem watcher runs only on Windows."
                        );
                        ExitCode::FAILURE
                    }
                }
                Err(error) => {
                    eprintln!("TraceFact filesystem watch failed: {error}");
                    ExitCode::FAILURE
                }
            },
            _ => {
                eprintln!("Usage: tracefact watch-files <directory> [duration_seconds]");
                eprintln!("Quote directory paths that contain spaces.");
                ExitCode::FAILURE
            }
        },
        Some("process") => match args.as_slice() {
            [value] => match parse_pid(value) {
                Ok(pid) => match run_process(pid) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("TraceFact could not observe process {pid}: {error}");
                        ExitCode::FAILURE
                    }
                },
                Err(error) => {
                    eprintln!("TraceFact could not observe process: {error}");
                    ExitCode::FAILURE
                }
            },
            _ => {
                eprintln!("Usage: tracefact process <pid>");
                ExitCode::FAILURE
            }
        },
        Some("inspect") => commands::handle_inspect(&args),
        Some("recover") => commands::recover::handle_recover(&args),
        Some("export") => commands::handle_export(&args),
        Some("baseline") => commands::handle_baseline(&args),
        Some("compare") => commands::handle_compare(&args),
        Some("history") => commands::handle_history(&args),
        Some("help") | Some("--help") | Some("-h") => {
            eprintln!("Help does not accept additional arguments.");
            ExitCode::FAILURE
        }
        Some("doctor") => {
            eprintln!("Usage: tracefact doctor");
            ExitCode::FAILURE
        }
        Some("demo") => {
            eprintln!("Usage: tracefact demo");
            ExitCode::FAILURE
        }
        Some(unknown) => {
            eprintln!("Unknown command: {unknown}");
            print_help();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod cli_input_tests {
    use super::{parse_duration, parse_pid, parse_watch_args, run_event_id};

    #[test]
    fn pid_must_be_a_positive_u32() {
        assert_eq!(parse_pid("42").unwrap(), 42);
        assert!(parse_pid("0").is_err());
        assert!(parse_pid("-1").is_err());
        assert!(parse_pid("not-a-pid").is_err());
        assert!(parse_pid("4294967296").is_err());
    }

    #[test]
    fn watch_duration_must_be_positive() {
        assert_eq!(parse_duration("15").unwrap(), 15);
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("-2").is_err());
        assert!(parse_duration("many").is_err());
    }

    #[test]
    fn watch_args_accept_an_optional_positive_duration() {
        assert_eq!(parse_watch_args(&["42".to_string()]).unwrap(), (42, None));
        assert_eq!(
            parse_watch_args(&[
                "42".to_string(),
                "--duration".to_string(),
                "300".to_string()
            ])
            .unwrap(),
            (42, Some(300))
        );
        assert!(
            parse_watch_args(&["42".to_string(), "--duration".to_string(), "0".to_string()])
                .is_err()
        );
        assert!(
            parse_watch_args(&["42".to_string(), "--other".to_string(), "300".to_string()])
                .is_err()
        );
    }

    #[test]
    fn event_ids_are_scoped_to_their_run() {
        assert_ne!(run_event_id("snap-one", 0), run_event_id("snap-two", 0));
        assert_eq!(run_event_id("snap-one", 4), "snap-one-event-4");
    }
}

#[cfg(all(test, windows))]
mod run_identity_tests {
    use super::new_run_identity;

    #[test]
    fn run_ids_do_not_collide_for_repeated_snapshots() {
        let (_, first) = new_run_identity("snap", None).unwrap();
        let (_, second) = new_run_identity("snap", None).unwrap();
        assert_ne!(first, second);
        assert!(first.starts_with("snap-"));
        assert!(second.starts_with("snap-"));
    }
}

#[cfg(all(test, windows))]
mod network_flow_tests {
    use super::{ActiveProcess, NetworkFlowKey};
    use std::net::SocketAddr;

    #[test]
    fn flow_key_is_independent_of_endpoint_direction() {
        let left: SocketAddr = "192.0.2.10:51000".parse().unwrap();
        let right: SocketAddr = "198.51.100.15:443".parse().unwrap();

        assert_eq!(
            NetworkFlowKey::new(1234, 100, left, right),
            NetworkFlowKey::new(1234, 100, right, left)
        );
    }

    #[test]
    fn flow_key_is_scoped_to_process_id() {
        let left: SocketAddr = "192.0.2.10:51000".parse().unwrap();
        let right: SocketAddr = "198.51.100.15:443".parse().unwrap();

        assert_ne!(
            NetworkFlowKey::new(1234, 100, left, right),
            NetworkFlowKey::new(5678, 100, left, right)
        );
    }

    #[test]
    fn flow_key_is_scoped_to_process_generation_even_when_pid_and_endpoints_match() {
        let left: SocketAddr = "192.0.2.10:51000".parse().unwrap();
        let right: SocketAddr = "198.51.100.15:443".parse().unwrap();

        assert_ne!(
            NetworkFlowKey::new(1234, 100, left, right),
            NetworkFlowKey::new(1234, 200, left, right)
        );
    }

    #[test]
    fn process_exit_timestamp_is_recorded_only_for_matching_pid_generation() {
        use super::{note_process_instance_exit, NetworkFlowKey, TrackedNetworkFlow};
        use std::collections::HashMap;

        let source: SocketAddr = "10.0.0.2:51000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.15:443".parse().unwrap();
        let key = NetworkFlowKey::new(1234, 100, source, destination);
        let process = ActiveProcess {
            name: "worker.exe".to_string(),
            depth: 1,
            parent_pid: Some(10),
            creation_time_100ns: Some(100),
            tree_membership_verified: true,
        };
        let mut flows = HashMap::from([(
            key,
            TrackedNetworkFlow {
                target: "198.51.100.15:443".to_string(),
                process,
                opened_at_100ns: 150,
                process_exit_time_100ns: None,
            },
        )]);

        note_process_instance_exit(&mut flows, 1234, Some(200), 300);
        assert_eq!(flows.values().next().unwrap().process_exit_time_100ns, None);
        note_process_instance_exit(&mut flows, 1234, Some(100), 300);
        assert_eq!(
            flows.values().next().unwrap().process_exit_time_100ns,
            Some(300)
        );
    }

    #[test]
    fn old_disconnect_is_rejected_when_pid_has_been_reused() {
        use super::{cached_flow_matches_disconnect, ActiveProcess, TrackedNetworkFlow};

        let flow = TrackedNetworkFlow {
            target: "198.51.100.15:443".to_string(),
            process: ActiveProcess {
                name: "worker.exe".to_string(),
                depth: 1,
                parent_pid: Some(10),
                creation_time_100ns: Some(100),
                tree_membership_verified: true,
            },
            opened_at_100ns: 150,
            process_exit_time_100ns: None,
        };
        let reused_process = ActiveProcess {
            name: "worker.exe".to_string(),
            depth: 1,
            parent_pid: Some(10),
            creation_time_100ns: Some(200),
            tree_membership_verified: true,
        };

        assert!(!cached_flow_matches_disconnect(
            250,
            &flow,
            Some(&reused_process),
            Some(200),
            None
        ));
        assert!(!cached_flow_matches_disconnect(
            175,
            &flow,
            Some(&reused_process),
            Some(200),
            None
        ));
        assert!(!cached_flow_matches_disconnect(
            149, &flow, None, None, None
        ));
        let mut exited_flow = flow.clone();
        exited_flow.process_exit_time_100ns = Some(190);
        assert!(cached_flow_matches_disconnect(
            180,
            &exited_flow,
            None,
            None,
            None
        ));
        assert!(cached_flow_matches_disconnect(
            191,
            &exited_flow,
            None,
            None,
            None
        ));
        assert!(!cached_flow_matches_disconnect(
            200,
            &exited_flow,
            Some(&reused_process),
            Some(200),
            None
        ));
    }

    #[test]
    fn disconnect_selects_the_flow_generation_that_matches_its_timestamp() {
        use super::{
            cached_process_for_disconnect, ActiveProcess, NetworkFlowKey, TrackedNetworkFlow,
        };
        use crate::collectors::windows_network::NetworkOperation;
        use std::collections::HashMap;

        let source: SocketAddr = "10.0.0.2:51000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.15:443".parse().unwrap();
        let old_key = NetworkFlowKey::new(1234, 100, source, destination);
        let new_key = NetworkFlowKey::new(1234, 200, source, destination);
        let mk_flow = |created, opened| TrackedNetworkFlow {
            target: format!("generation-{created}"),
            process: ActiveProcess {
                name: "worker.exe".to_string(),
                depth: 1,
                parent_pid: Some(10),
                creation_time_100ns: Some(created),
                tree_membership_verified: true,
            },
            opened_at_100ns: opened,
            process_exit_time_100ns: (created == 100).then_some(190),
        };
        let flows = HashMap::from([
            (old_key.clone(), mk_flow(100, 150)),
            (new_key.clone(), mk_flow(200, 210)),
        ]);
        let current = ActiveProcess {
            name: "worker.exe".to_string(),
            depth: 1,
            parent_pid: Some(10),
            creation_time_100ns: Some(200),
            tree_membership_verified: true,
        };

        let old_disconnect = cached_process_for_disconnect(
            NetworkOperation::Disconnect,
            1234,
            source,
            destination,
            180,
            Some(&current),
            Some(200),
            Some(200),
            &flows,
        )
        .expect("a pre-reuse disconnect should match the old flow");
        assert_eq!(old_disconnect.0, old_key);

        let new_disconnect = cached_process_for_disconnect(
            NetworkOperation::Disconnect,
            1234,
            source,
            destination,
            220,
            Some(&current),
            Some(200),
            Some(200),
            &flows,
        )
        .expect("a post-reuse disconnect should match the new flow");
        assert_eq!(new_disconnect.0, new_key);
    }

    #[test]
    fn disconnect_requires_a_cached_process_instance() {
        use super::cached_process_for_disconnect;
        use crate::collectors::windows_network::NetworkOperation;
        use std::collections::HashMap;

        let source: SocketAddr = "10.0.0.2:51000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.15:443".parse().unwrap();
        let flows = HashMap::new();
        assert!(cached_process_for_disconnect(
            NetworkOperation::Disconnect,
            1234,
            source,
            destination,
            175,
            None,
            None,
            None,
            &flows,
        )
        .is_none());
    }

    #[test]
    fn disconnect_can_reuse_process_identity_after_exit() {
        use super::{
            cached_flow_matches_disconnect, cached_process_for_disconnect, ActiveProcess,
            NetworkFlowKey, TrackedNetworkFlow,
        };
        use crate::collectors::windows_network::NetworkOperation;
        use std::collections::HashMap;

        let source: SocketAddr = "10.0.0.2:51000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.15:443".parse().unwrap();
        let key = NetworkFlowKey::new(1234, 100, source, destination);
        let process = ActiveProcess {
            name: "powershell.exe".to_string(),
            depth: 1,
            parent_pid: Some(5678),
            creation_time_100ns: Some(100),
            tree_membership_verified: true,
        };
        let mut flows = HashMap::new();
        flows.insert(
            key.clone(),
            TrackedNetworkFlow {
                target: "198.51.100.15:443".to_string(),
                process: process.clone(),
                opened_at_100ns: 150,
                process_exit_time_100ns: Some(200),
            },
        );

        let (recovered_key, recovered) = cached_process_for_disconnect(
            NetworkOperation::Disconnect,
            1234,
            source,
            destination,
            175,
            None,
            None,
            None,
            &flows,
        )
        .expect("the observed flow should retain its process identity");
        assert_eq!(recovered_key, key);
        assert_eq!(flows.get(&key).unwrap().target, "198.51.100.15:443");
        assert_eq!(recovered.process.name, "powershell.exe");
        assert_eq!(recovered.process.depth, 1);
        assert_eq!(recovered.process.parent_pid, Some(5678));
        assert!(cached_flow_matches_disconnect(
            175, &recovered, None, None, None
        ));
        assert!(!cached_flow_matches_disconnect(
            250,
            &recovered,
            None,
            None,
            Some(200)
        ));
        assert!(cached_process_for_disconnect(
            NetworkOperation::Connect,
            1234,
            source,
            destination,
            175,
            None,
            None,
            None,
            &flows,
        )
        .is_none());
    }
}

#[cfg(all(test, windows))]
mod process_exit_reconciliation_tests {
    use super::{reconcile_process_exit, ActiveProcess};
    use std::collections::{BTreeMap, HashMap, VecDeque};

    fn process(name: &str, created: u64) -> ActiveProcess {
        ActiveProcess {
            name: name.to_string(),
            depth: 1,
            parent_pid: Some(10),
            creation_time_100ns: Some(created),
            tree_membership_verified: true,
        }
    }

    #[test]
    fn a_new_live_pid_generation_blocks_a_late_stop_before_its_start_is_reconciled() {
        use super::newer_live_generation_blocks_exit;

        let active = BTreeMap::from([(42, process("worker.exe", 100))]);
        let retired = VecDeque::new();
        assert!(newer_live_generation_blocks_exit(
            &active, &retired, 42, 200, 250
        ));
        assert!(!newer_live_generation_blocks_exit(
            &active, &retired, 42, 200, 150
        ));
        assert!(!newer_live_generation_blocks_exit(
            &active, &retired, 42, 100, 250
        ));
    }

    #[test]
    fn a_new_live_generation_is_detected_when_only_retired_history_remains() {
        use super::newer_live_generation_blocks_exit;

        let active = BTreeMap::new();
        let retired = VecDeque::from([(42, process("worker.exe", 100))]);
        assert!(newer_live_generation_blocks_exit(
            &active, &retired, 42, 200, 250
        ));
        assert!(!newer_live_generation_blocks_exit(
            &active, &retired, 42, 200, 150
        ));
    }

    #[test]
    fn delayed_exit_is_matched_to_retired_pid_generation() {
        let mut active = BTreeMap::from([(42, process("worker.exe", 200))]);
        let mut retired = VecDeque::from([(42, process("worker.exe", 100))]);
        let fences = HashMap::new();

        let (matched, retired_generation) =
            reconcile_process_exit(&mut active, &mut retired, 42, "worker.exe", 150, &fences)
                .expect("the older generation should be identifiable");

        assert!(retired_generation);
        assert_eq!(matched.creation_time_100ns, Some(100));
        assert_eq!(active.get(&42).unwrap().creation_time_100ns, Some(200));
    }

    #[test]
    fn stale_exit_without_history_cannot_remove_the_new_generation() {
        let mut active = BTreeMap::from([(42, process("worker.exe", 200))]);
        let mut retired = VecDeque::new();
        let fences = HashMap::new();

        assert!(
            reconcile_process_exit(&mut active, &mut retired, 42, "worker.exe", 150, &fences,)
                .is_none()
        );
        assert_eq!(active.get(&42).unwrap().creation_time_100ns, Some(200));
    }

    #[test]
    fn a_duplicate_current_generation_exit_cannot_match_an_older_retired_instance() {
        let mut active = BTreeMap::from([(42, process("worker.exe", 200))]);
        let mut retired = VecDeque::from([(42, process("worker.exe", 100))]);
        let fences = HashMap::from([(42, 200)]);

        let _ = reconcile_process_exit(&mut active, &mut retired, 42, "worker.exe", 250, &fences)
            .expect("the current generation should match");
        assert!(active.is_empty());
        assert!(
            reconcile_process_exit(&mut active, &mut retired, 42, "worker.exe", 250, &fences,)
                .is_none()
        );
    }

    #[test]
    fn current_generation_exit_removes_only_the_current_process() {
        let mut active = BTreeMap::from([(42, process("worker.exe", 200))]);
        let mut retired = VecDeque::from([(42, process("worker.exe", 100))]);
        let fences = HashMap::from([(42, 200)]);

        let (matched, retired_generation) =
            reconcile_process_exit(&mut active, &mut retired, 42, "worker.exe", 250, &fences)
                .expect("current generation exit should match");
        assert!(!retired_generation);
        assert_eq!(matched.creation_time_100ns, Some(200));
        assert!(!active.contains_key(&42));
        assert_eq!(retired.len(), 1);
    }
}

#[cfg(all(test, windows))]
mod process_start_fence_tests {
    use super::{reconcile_process_exit, ActiveProcess};
    use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

    #[test]
    fn only_selected_or_retired_pids_are_considered_tracked() {
        use super::process_pid_is_tracked;

        let active = BTreeMap::from([(
            42,
            ActiveProcess {
                name: "worker.exe".to_string(),
                depth: 1,
                parent_pid: Some(10),
                creation_time_100ns: Some(100),
                tree_membership_verified: true,
            },
        )]);
        let retired = VecDeque::from([(
            43,
            ActiveProcess {
                name: "old.exe".to_string(),
                depth: 1,
                parent_pid: Some(10),
                creation_time_100ns: Some(50),
                tree_membership_verified: true,
            },
        )]);
        assert!(process_pid_is_tracked(&active, &retired, 42));
        assert!(process_pid_is_tracked(&active, &retired, 43));
        assert!(!process_pid_is_tracked(&active, &retired, 44));
    }

    #[test]
    fn start_fences_keep_the_latest_confirmed_generation_and_have_a_fixed_bound() {
        use super::{record_process_start_fence, PROCESS_START_FENCE_LIMIT};

        let mut fences = HashMap::new();
        record_process_start_fence(&mut fences, 42, 150).unwrap();
        record_process_start_fence(&mut fences, 42, 200).unwrap();
        assert_eq!(fences.get(&42), Some(&200));
        for pid in 1..=PROCESS_START_FENCE_LIMIT as u32 {
            record_process_start_fence(&mut fences, pid, u64::from(pid)).unwrap();
        }
        assert!(record_process_start_fence(
            &mut fences,
            PROCESS_START_FENCE_LIMIT as u32 + 1,
            999_999,
        )
        .is_err());
        assert_eq!(fences.len(), PROCESS_START_FENCE_LIMIT);
    }

    #[test]
    fn ambiguous_process_pids_remain_bounded_and_persistently_tainted() {
        use super::{mark_process_identity_ambiguous, PROCESS_START_FENCE_LIMIT};
        let mut ambiguous = BTreeSet::new();
        mark_process_identity_ambiguous(&mut ambiguous, 42).unwrap();
        mark_process_identity_ambiguous(&mut ambiguous, 42).unwrap();
        assert_eq!(ambiguous, BTreeSet::from([42]));
        for pid in 1..=PROCESS_START_FENCE_LIMIT as u32 {
            mark_process_identity_ambiguous(&mut ambiguous, pid).unwrap();
        }
        assert_eq!(ambiguous.len(), PROCESS_START_FENCE_LIMIT);
        assert!(mark_process_identity_ambiguous(
            &mut ambiguous,
            PROCESS_START_FENCE_LIMIT as u32 + 1
        )
        .is_err());
    }

    #[test]
    fn exit_after_an_unverified_reused_pid_start_does_not_remove_the_old_generation() {
        let mut active = BTreeMap::from([(
            42,
            ActiveProcess {
                name: "worker.exe".to_string(),
                depth: 1,
                parent_pid: Some(10),
                creation_time_100ns: Some(100),
                tree_membership_verified: true,
            },
        )]);
        let mut retired = VecDeque::new();
        let fences = HashMap::from([(42, 150)]);
        assert!(
            reconcile_process_exit(&mut active, &mut retired, 42, "worker.exe", 175, &fences,)
                .is_none()
        );
        assert_eq!(active.get(&42).unwrap().creation_time_100ns, Some(100));
    }

    #[test]
    fn exit_before_a_reused_pid_start_can_still_match_the_old_generation() {
        let mut active = BTreeMap::from([(
            42,
            ActiveProcess {
                name: "worker.exe".to_string(),
                depth: 1,
                parent_pid: Some(10),
                creation_time_100ns: Some(100),
                tree_membership_verified: true,
            },
        )]);
        let mut retired = VecDeque::new();
        let fences = HashMap::from([(42, 200)]);

        let (matched, retired_generation) =
            reconcile_process_exit(&mut active, &mut retired, 42, "worker.exe", 150, &fences)
                .expect("an exit before the new generation should match the old one");
        assert!(!retired_generation);
        assert_eq!(matched.creation_time_100ns, Some(100));
        assert!(active.is_empty());
    }
}
