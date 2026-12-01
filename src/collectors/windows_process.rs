use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use wmi::WMIConnection;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::collectors::{Collector, CollectorError};
use crate::model::{EventType, ProcessIdentity, RuntimeEvent, Sensitivity};

const ERROR_NO_MORE_FILES: u32 = 18;
pub const PROCESS_EVENT_QUEUE_CAPACITY: usize = 4096;
const PROCESS_DROPPED_START_FENCE_LIMIT: usize = 8192;

#[derive(Debug, Clone)]
pub(crate) struct ProcessRecord {
    pid: u32,
    parent_pid: u32,
    name: String,
    thread_count: u32,
    creation_time_100ns: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct ProcessTreeMember {
    pub parent_pid: Option<u32>,
    pub name: String,
    pub depth: u32,
    pub creation_time_100ns: Option<u64>,
    pub tree_membership_verified: bool,
}

#[derive(Debug, Clone)]
struct SelectedProcess {
    pid: u32,
    parent_pid: u32,
    name: String,
    thread_count: u32,
    depth: u32,
    creation_time_100ns: Option<u64>,
    tree_membership_verified: bool,
}

struct SnapshotHandle(HANDLE);

impl SnapshotHandle {
    fn new() -> Result<Self, CollectorError> {
        let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(windows_error(
                "windows_process",
                "CreateToolhelp32Snapshot failed",
            ));
        }
        Ok(Self(handle))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub struct WindowsProcessCollector {
    root_pid: u32,
    root_creation_time_100ns: Option<u64>,
    sequence: u64,
}

impl WindowsProcessCollector {
    pub fn new(root_pid: u32) -> Self {
        Self {
            root_pid,
            root_creation_time_100ns: process_creation_time_100ns(root_pid),
            sequence: 0,
        }
    }

    pub fn root_pid(&self) -> u32 {
        self.root_pid
    }

    pub fn collect_once(&mut self) -> Result<Vec<RuntimeEvent>, CollectorError> {
        let timestamp_ms = Self::now_ms();
        let expected_root_creation = self.root_creation_time_100ns.ok_or_else(|| {
            CollectorError::new(
                "windows_process",
                format!(
                    "Could not verify the creation time for root PID {}.",
                    self.root_pid
                ),
            )
        })?;
        let processes = Self::enumerate_processes()?;
        let actual_root_creation = processes
            .iter()
            .find(|process| process.pid == self.root_pid)
            .and_then(|process| process.creation_time_100ns);
        if actual_root_creation != Some(expected_root_creation) {
            return Err(CollectorError::new(
                "windows_process",
                format!(
                    "Root PID {} changed process generation before its snapshot.",
                    self.root_pid
                ),
            ));
        }
        let selected = Self::select_process_tree(&processes, self.root_pid)?;
        let mut events = Vec::with_capacity(selected.len());

        for process in selected {
            self.sequence = self.sequence.wrapping_add(1);
            let relationship = if process.pid == self.root_pid {
                "root"
            } else {
                "child"
            };

            let executable = process.name.clone();
            events.push(RuntimeEvent {
                id: process_observation_id(timestamp_ms, self.root_pid, process.pid, self.sequence),
                timestamp_ms,
                event_type: EventType::ProcessObserved,
                process: ProcessIdentity {
                    pid: process.pid,
                    executable: executable.clone(),
                    command_line: None,
                    parent_pid: Some(process.parent_pid).filter(|pid| *pid != 0),
                },
                subject: "process".to_string(),
                target: Some(executable),
                metadata: serde_json::json!({
                    "root_pid": self.root_pid,
                    "parent_pid": process.parent_pid,
                    "depth": process.depth,
                    "relationship": relationship,
                    "thread_count": process.thread_count,
                    "process_instance_id": process_instance_id(process.pid, process.creation_time_100ns),
                    "process_creation_time_100ns": process.creation_time_100ns,
                    "identity_verified": process.creation_time_100ns.is_some(),
                    "tree_membership_verified": process.tree_membership_verified
                }),
                source: self.name().to_string(),
                sensitivity: Sensitivity::SystemMetadata,
            });
        }

        Ok(events)
    }

    pub(crate) fn enumerate_processes() -> Result<Vec<ProcessRecord>, CollectorError> {
        let snapshot_started_at_100ns =
            system_time_filetime_100ns(SystemTime::now()).ok_or_else(|| {
                CollectorError::new(
                    "windows_process",
                    "Could not read the system clock before taking a process snapshot.",
                )
            })?;
        let snapshot = SnapshotHandle::new()?;
        unsafe { Self::read_process_snapshot(snapshot.raw(), snapshot_started_at_100ns) }
    }

    unsafe fn read_process_snapshot(
        snapshot: HANDLE,
        snapshot_started_at_100ns: u64,
    ) -> Result<Vec<ProcessRecord>, CollectorError> {
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if Process32FirstW(snapshot, &mut entry) == 0 {
            return Err(windows_error("windows_process", "Process32FirstW failed"));
        }

        let mut processes = Vec::new();

        loop {
            processes.push(ProcessRecord {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                name: utf16_string(&entry.szExeFile),
                thread_count: entry.cntThreads,
                creation_time_100ns: process_creation_time_100ns(entry.th32ProcessID)
                    .filter(|created_at| *created_at < snapshot_started_at_100ns),
            });

            if Process32NextW(snapshot, &mut entry) != 0 {
                continue;
            }

            let error = GetLastError();
            if error == ERROR_NO_MORE_FILES {
                break;
            }

            return Err(CollectorError::new(
                "windows_process",
                format!("Process32NextW failed with Windows error {error}."),
            ));
        }

        Ok(processes)
    }

    fn select_process_tree(
        processes: &[ProcessRecord],
        root_pid: u32,
    ) -> Result<Vec<SelectedProcess>, CollectorError> {
        let process_by_pid: BTreeMap<u32, &ProcessRecord> = processes
            .iter()
            .map(|process| (process.pid, process))
            .collect();

        let root = process_by_pid.get(&root_pid).ok_or_else(|| {
            CollectorError::new(
                "windows_process",
                format!("Process with PID {root_pid} was not found."),
            )
        })?;
        if root.creation_time_100ns.is_none() {
            return Err(CollectorError::new(
                "windows_process",
                format!("Could not verify the creation time for root PID {root_pid}."),
            ));
        }

        let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for process in process_by_pid.values() {
            children
                .entry(process.parent_pid)
                .or_default()
                .push(process.pid);
        }
        for child_pids in children.values_mut() {
            child_pids.sort_unstable();
        }

        let mut queue = VecDeque::new();
        queue.push_back((root_pid, 0_u32, true));
        let mut selected_pids = BTreeSet::new();
        let mut selected = Vec::new();

        while let Some((pid, depth, lineage_verified)) = queue.pop_front() {
            if !selected_pids.insert(pid) {
                continue;
            }
            let Some(process) = process_by_pid.get(&pid) else {
                continue;
            };
            let tree_membership_verified =
                lineage_verified && process.creation_time_100ns.is_some();
            selected.push(SelectedProcess {
                pid: process.pid,
                parent_pid: process.parent_pid,
                name: process.name.clone(),
                thread_count: process.thread_count,
                depth,
                creation_time_100ns: process.creation_time_100ns,
                tree_membership_verified,
            });

            if let Some(child_pids) = children.get(&pid) {
                for child_pid in child_pids {
                    let Some(child) = process_by_pid.get(child_pid) else {
                        continue;
                    };
                    let child_lineage_verified =
                        match (process.creation_time_100ns, child.creation_time_100ns) {
                            (Some(parent_created), Some(child_created)) => {
                                // Equal timestamps cannot establish parent-before-child ordering.
                                tree_membership_verified && parent_created < child_created
                            }
                            _ => false,
                        };
                    queue.push_back((*child_pid, depth.saturating_add(1), child_lineage_verified));
                }
            }
        }

        selected.sort_by_key(|process| (process.depth, process.pid));
        if selected.is_empty() {
            return Err(CollectorError::new(
                "windows_process",
                format!("Process with PID {root_pid} was not found."),
            ));
        }
        Ok(selected)
    }

    pub(crate) fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
            .unwrap_or(0)
    }
}

fn process_observation_id(timestamp_ms: i64, root_pid: u32, pid: u32, sequence: u64) -> String {
    format!("winproc-{timestamp_ms}-{root_pid}-{pid}-{sequence}")
}

impl Collector for WindowsProcessCollector {
    fn name(&self) -> &'static str {
        "windows_process"
    }

    fn collect(&mut self) -> Result<Vec<RuntimeEvent>, CollectorError> {
        self.collect_once()
    }
}

#[derive(Debug)]
pub enum ProcessWatchEvent {
    Start(ProcessStartTrace),
    Exit(ProcessStopTrace),
}

#[derive(Debug)]
pub enum ProcessWatchControl {
    Ready(WatchSource),
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WatchSource {
    Starts,
    Exits,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessEventDropCounts {
    pub start_events: usize,
    pub exit_events: usize,
}

#[derive(Default)]
struct ProcessEventQueueState {
    stopped: bool,
    dropped: ProcessEventDropCounts,
    dropped_start_fences: HashMap<u32, Option<u64>>,
    dropped_start_fence_tracking_overflow: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_ProcessStartTrace")]
#[serde(rename_all = "PascalCase")]
pub struct ProcessStartTrace {
    #[serde(rename = "TIME_CREATED")]
    pub time_created_100ns: Option<u64>,
    pub process_id: u32,
    pub parent_process_id: u32,
    pub process_name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_ProcessStopTrace")]
#[serde(rename_all = "PascalCase")]
pub struct ProcessStopTrace {
    #[serde(rename = "TIME_CREATED")]
    pub time_created_100ns: Option<u64>,
    pub process_id: u32,
    pub parent_process_id: u32,
    pub process_name: String,
    pub exit_status: u32,
}

pub struct WindowsProcessEventWatcher {
    receiver: Receiver<ProcessWatchEvent>,
    control_receiver: Receiver<ProcessWatchControl>,
    queue_state: Arc<Mutex<ProcessEventQueueState>>,
}

impl WindowsProcessEventWatcher {
    pub fn start() -> Self {
        let (sender, receiver) = mpsc::sync_channel(PROCESS_EVENT_QUEUE_CAPACITY);
        let (control_sender, control_receiver) = mpsc::channel();
        let queue_state = Arc::new(Mutex::new(ProcessEventQueueState::default()));
        spawn_start_watcher(
            sender.clone(),
            control_sender.clone(),
            Arc::clone(&queue_state),
        );
        spawn_exit_watcher(sender, control_sender, Arc::clone(&queue_state));
        Self {
            receiver,
            control_receiver,
            queue_state,
        }
    }

    pub fn receiver(&self) -> &Receiver<ProcessWatchEvent> {
        &self.receiver
    }

    pub fn control_receiver(&self) -> &Receiver<ProcessWatchControl> {
        &self.control_receiver
    }

    pub fn stop_event_collection(&self) -> ProcessEventDropCounts {
        let mut state = self
            .queue_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.stopped = true;
        state.dropped
    }

    /// Returns the earliest timestamp of a dropped start notification for this PID.
    /// `Some(None)` means identity ordering was lost or the bounded fence map overflowed.
    pub fn dropped_start_fence(&self, pid: u32) -> Option<Option<u64>> {
        let state = self
            .queue_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .dropped_start_fences
            .get(&pid)
            .copied()
            .or_else(|| state.dropped_start_fence_tracking_overflow.then_some(None))
    }

    /// Reports whether this PID has a known dropped Start notification.
    /// Global fence-map overflow is handled only for already-tracked PIDs.
    pub fn has_dropped_start_fence(&self, pid: u32) -> bool {
        let state = self
            .queue_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.dropped_start_fences.contains_key(&pid)
    }
}

fn try_send_process_event(
    sender: &SyncSender<ProcessWatchEvent>,
    queue_state: &Mutex<ProcessEventQueueState>,
    event: ProcessWatchEvent,
) -> bool {
    let mut state = queue_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if state.stopped {
        return false;
    }

    match sender.try_send(event) {
        Ok(()) => true,
        Err(TrySendError::Full(event)) => {
            match &event {
                ProcessWatchEvent::Start(start) => {
                    state.dropped.start_events = state.dropped.start_events.saturating_add(1);
                    if state.dropped_start_fences.contains_key(&start.process_id)
                        || state.dropped_start_fences.len() < PROCESS_DROPPED_START_FENCE_LIMIT
                    {
                        let fence = state
                            .dropped_start_fences
                            .entry(start.process_id)
                            .or_insert(start.time_created_100ns);
                        *fence = match (*fence, start.time_created_100ns) {
                            (Some(previous), Some(current)) => Some(previous.min(current)),
                            _ => None,
                        };
                    } else {
                        state.dropped_start_fence_tracking_overflow = true;
                    }
                }
                ProcessWatchEvent::Exit(_) => {
                    state.dropped.exit_events = state.dropped.exit_events.saturating_add(1);
                }
            }
            true
        }
        Err(TrySendError::Disconnected(_)) => false,
    }
}

fn spawn_start_watcher(
    sender: SyncSender<ProcessWatchEvent>,
    control_sender: mpsc::Sender<ProcessWatchControl>,
    queue_state: Arc<Mutex<ProcessEventQueueState>>,
) {
    let thread_control_sender = control_sender.clone();
    let result = thread::Builder::new()
        .name("tracefact-process-starts".to_string())
        .spawn(move || {
            let connection = match WMIConnection::new() {
                Ok(connection) => connection,
                Err(error) => {
                    let _ = thread_control_sender.send(ProcessWatchControl::Error(format!(
                        "Could not connect to WMI for process start events: {error}"
                    )));
                    return;
                }
            };

            let events = match connection.notification::<ProcessStartTrace>() {
                Ok(events) => events,
                Err(error) => {
                    let _ = thread_control_sender.send(ProcessWatchControl::Error(format!(
                        "Could not subscribe to Windows process start events: {error}"
                    )));
                    return;
                }
            };

            if thread_control_sender
                .send(ProcessWatchControl::Ready(WatchSource::Starts))
                .is_err()
            {
                return;
            }

            for result in events {
                match result {
                    Ok(event) => {
                        if !try_send_process_event(
                            &sender,
                            &queue_state,
                            ProcessWatchEvent::Start(event),
                        ) {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = thread_control_sender.send(ProcessWatchControl::Error(format!(
                            "Windows process start event stream failed: {error}"
                        )));
                        break;
                    }
                }
            }
        });

    if let Err(error) = result {
        let _ = control_sender.send(ProcessWatchControl::Error(format!(
            "Could not start the process start watcher thread: {error}"
        )));
    }
}

fn spawn_exit_watcher(
    sender: SyncSender<ProcessWatchEvent>,
    control_sender: mpsc::Sender<ProcessWatchControl>,
    queue_state: Arc<Mutex<ProcessEventQueueState>>,
) {
    let thread_control_sender = control_sender.clone();
    let result = thread::Builder::new()
        .name("tracefact-process-exits".to_string())
        .spawn(move || {
            let connection = match WMIConnection::new() {
                Ok(connection) => connection,
                Err(error) => {
                    let _ = thread_control_sender.send(ProcessWatchControl::Error(format!(
                        "Could not connect to WMI for process exit events: {error}"
                    )));
                    return;
                }
            };

            let events = match connection.notification::<ProcessStopTrace>() {
                Ok(events) => events,
                Err(error) => {
                    let _ = thread_control_sender.send(ProcessWatchControl::Error(format!(
                        "Could not subscribe to Windows process exit events: {error}"
                    )));
                    return;
                }
            };

            if thread_control_sender
                .send(ProcessWatchControl::Ready(WatchSource::Exits))
                .is_err()
            {
                return;
            }

            for result in events {
                match result {
                    Ok(event) => {
                        if !try_send_process_event(
                            &sender,
                            &queue_state,
                            ProcessWatchEvent::Exit(event),
                        ) {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = thread_control_sender.send(ProcessWatchControl::Error(format!(
                            "Windows process exit event stream failed: {error}"
                        )));
                        break;
                    }
                }
            }
        });

    if let Err(error) = result {
        let _ = control_sender.send(ProcessWatchControl::Error(format!(
            "Could not start the process exit watcher thread: {error}"
        )));
    }
}

fn process_event_metadata(
    root_pid: u32,
    process_pid: u32,
    parent_pid: u32,
    depth: u32,
    relationship: &str,
    creation_time_100ns: Option<u64>,
    tree_membership_verified: bool,
) -> serde_json::Value {
    serde_json::json!({
        "root_pid": root_pid,
        "parent_pid": parent_pid,
        "depth": depth,
        "relationship": relationship,
        "process_instance_id": process_instance_id(process_pid, creation_time_100ns),
        "process_creation_time_100ns": creation_time_100ns,
        "identity_verified": creation_time_100ns.is_some(),
        "tree_membership_verified": tree_membership_verified
    })
}

pub fn build_process_lifecycle_event(
    run_id: &str,
    sequence: u64,
    root_pid: u32,
    timestamp_ms: i64,
    start: &ProcessStartTrace,
    depth: u32,
    creation_time_100ns: Option<u64>,
) -> RuntimeEvent {
    RuntimeEvent {
        id: format!("{run_id}-event-{sequence}"),
        timestamp_ms,
        event_type: EventType::ProcessStart,
        process: ProcessIdentity {
            pid: start.process_id,
            executable: start.process_name.clone(),
            command_line: None,
            parent_pid: Some(start.parent_process_id).filter(|pid| *pid != 0),
        },
        subject: "process".to_string(),
        target: Some(start.process_name.clone()),
        metadata: process_event_metadata(
            root_pid,
            start.process_id,
            start.parent_process_id,
            depth,
            "child",
            creation_time_100ns,
            true,
        ),
        source: "windows_process_watch".to_string(),
        sensitivity: Sensitivity::SystemMetadata,
    }
}

pub fn build_process_watch_summary_event(
    run_id: &str,
    sequence: u64,
    root_pid: u32,
    root_creation_time_100ns: u64,
    timestamp_ms: i64,
    dropped: ProcessEventDropCounts,
    unpersisted_events_at_stop: usize,
    unclassified_events: usize,
    reconciled_pid_reuse_events: usize,
    retired_process_instances_evicted: usize,
) -> RuntimeEvent {
    RuntimeEvent {
        id: format!("{run_id}-event-{sequence}"),
        timestamp_ms,
        event_type: EventType::ProcessObserved,
        process: ProcessIdentity {
            pid: root_pid,
            executable: "process-watch-summary".to_string(),
            command_line: None,
            parent_pid: None,
        },
        subject: "watch_summary".to_string(),
        target: None,
        metadata: serde_json::json!({
            "operation": "watch_summary",
            "root_pid": root_pid,
            "root_process_instance_id": process_instance_id(root_pid, Some(root_creation_time_100ns)),
            "dropped_start_events": dropped.start_events,
            "dropped_exit_events": dropped.exit_events,
            "unpersisted_events_at_stop": unpersisted_events_at_stop,
            "unclassified_events": unclassified_events,
            "reconciled_pid_reuse_events": reconciled_pid_reuse_events,
            "retired_process_instances_evicted": retired_process_instances_evicted,
            "process_instance_identity": "windows_filetime_v1",
            "queue_capacity": PROCESS_EVENT_QUEUE_CAPACITY
        }),
        source: "windows_process_watch".to_string(),
        sensitivity: Sensitivity::SystemMetadata,
    }
}

pub fn build_process_exit_event(
    run_id: &str,
    sequence: u64,
    root_pid: u32,
    timestamp_ms: i64,
    exit: &ProcessStopTrace,
    depth: u32,
    relationship: &str,
    creation_time_100ns: Option<u64>,
    tree_membership_verified: bool,
) -> RuntimeEvent {
    let mut metadata = process_event_metadata(
        root_pid,
        exit.process_id,
        exit.parent_process_id,
        depth,
        relationship,
        creation_time_100ns,
        tree_membership_verified,
    );
    if let Some(object) = metadata.as_object_mut() {
        object.insert(
            "exit_status".to_string(),
            serde_json::json!(exit.exit_status),
        );
    }

    RuntimeEvent {
        id: format!("{run_id}-event-{sequence}"),
        timestamp_ms,
        event_type: EventType::ProcessExit,
        process: ProcessIdentity {
            pid: exit.process_id,
            executable: exit.process_name.clone(),
            command_line: None,
            parent_pid: Some(exit.parent_process_id).filter(|pid| *pid != 0),
        },
        subject: "process".to_string(),
        target: Some(exit.process_name.clone()),
        metadata,
        source: "windows_process_watch".to_string(),
        sensitivity: Sensitivity::SystemMetadata,
    }
}

pub(crate) fn identify_process_in_tree_for_instance(
    root_pid: u32,
    root_creation_time_100ns: u64,
    target_pid: u32,
) -> Result<Option<ProcessTreeMember>, CollectorError> {
    let processes = WindowsProcessCollector::enumerate_processes()?;
    let Some(depth) = classify_process_depth_for_instance(
        &processes,
        root_pid,
        root_creation_time_100ns,
        target_pid,
    )?
    else {
        return Ok(None);
    };
    let Some(process) = processes.iter().find(|process| process.pid == target_pid) else {
        return Ok(None);
    };

    Ok(Some(ProcessTreeMember {
        parent_pid: Some(process.parent_pid).filter(|pid| *pid != 0),
        name: process.name.clone(),
        depth,
        creation_time_100ns: process.creation_time_100ns,
        tree_membership_verified: true,
    }))
}

pub(crate) fn classify_process_depth_for_instance(
    processes: &[ProcessRecord],
    root_pid: u32,
    root_creation_time_100ns: u64,
    target_pid: u32,
) -> Result<Option<u32>, CollectorError> {
    let by_pid: BTreeMap<u32, &ProcessRecord> = processes
        .iter()
        .map(|process| (process.pid, process))
        .collect();
    if by_pid
        .get(&root_pid)
        .and_then(|process| process.creation_time_100ns)
        != Some(root_creation_time_100ns)
    {
        return Err(CollectorError::new(
            "windows_process_watch",
            "The selected root PID no longer refers to the original process instance.",
        ));
    }
    if !by_pid.contains_key(&target_pid) {
        return Ok(None);
    }

    // First establish PID ancestry. A process outside the selected tree is
    // expected noise from the system-wide WMI notification subscription.
    let mut current = target_pid;
    let mut depth = 0_u32;
    let mut seen = BTreeSet::new();
    while current != root_pid {
        if !seen.insert(current) {
            return Err(CollectorError::new(
                "windows_process_watch",
                "A cycle was found in the process parent chain.",
            ));
        }
        let child = by_pid.get(&current).ok_or_else(|| {
            CollectorError::new(
                "windows_process_watch",
                "The process parent chain could not be completed from the current snapshot.",
            )
        })?;
        if child.parent_pid == 0 || child.parent_pid == child.pid {
            return Ok(None);
        }
        if !by_pid.contains_key(&child.parent_pid) {
            return Err(CollectorError::new(
                "windows_process_watch",
                "The process parent chain is incomplete; tree membership is unverified.",
            ));
        }
        current = child.parent_pid;
        depth = depth.saturating_add(1);
    }

    // Then verify that every PID on that chain still refers to a plausible
    // generation. Equal or reversed creation times are ambiguous, not proof.
    current = target_pid;
    let mut child_created = by_pid
        .get(&current)
        .and_then(|process| process.creation_time_100ns)
        .ok_or_else(|| {
            CollectorError::new(
                "windows_process_watch",
                "The target process creation time is unavailable.",
            )
        })?;
    while current != root_pid {
        let child = by_pid.get(&current).ok_or_else(|| {
            CollectorError::new(
                "windows_process_watch",
                "The target process disappeared from the snapshot.",
            )
        })?;
        let parent = by_pid.get(&child.parent_pid).ok_or_else(|| {
            CollectorError::new(
                "windows_process_watch",
                "A parent process disappeared from the snapshot.",
            )
        })?;
        let parent_created = parent.creation_time_100ns.ok_or_else(|| {
            CollectorError::new(
                "windows_process_watch",
                "A parent process creation time is unavailable.",
            )
        })?;
        if parent_created >= child_created {
            return Err(CollectorError::new(
                "windows_process_watch",
                "Parent and child creation times do not establish a valid process generation chain.",
            ));
        }
        child_created = parent_created;
        current = parent.pid;
    }

    Ok(Some(depth))
}

fn system_time_filetime_100ns(time: SystemTime) -> Option<u64> {
    let duration = time.duration_since(UNIX_EPOCH).ok()?;
    let unix_ticks = u64::try_from(duration.as_nanos() / 100).ok()?;
    unix_ticks.checked_add(WINDOWS_FILETIME_UNIX_EPOCH_OFFSET)
}

/// Returns the process creation FILETIME (100-nanosecond ticks since 1601 UTC).
pub(crate) fn process_pid_is_present(pid: u32) -> Result<bool, CollectorError> {
    let processes = WindowsProcessCollector::enumerate_processes()?;
    Ok(processes.iter().any(|process| process.pid == pid))
}

pub(crate) fn process_creation_time_100ns(pid: u32) -> Option<u64> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut user = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let succeeded =
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } != 0;
    unsafe { CloseHandle(handle) };
    if !succeeded {
        return None;
    }
    Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

const WINDOWS_FILETIME_UNIX_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

pub(crate) fn filetime_to_unix_ms(filetime_100ns: u64) -> Option<i64> {
    let unix_ticks = filetime_100ns.checked_sub(WINDOWS_FILETIME_UNIX_EPOCH_OFFSET)?;
    i64::try_from(unix_ticks / 10_000).ok()
}

pub(crate) fn unix_ms_to_filetime_100ns(timestamp_ms: i64) -> Option<u64> {
    let unix_ms = u64::try_from(timestamp_ms).ok()?;
    unix_ms
        .checked_mul(10_000)?
        .checked_add(WINDOWS_FILETIME_UNIX_EPOCH_OFFSET)
}

pub(crate) fn process_instance_id(pid: u32, creation_time_100ns: Option<u64>) -> Option<String> {
    creation_time_100ns.map(|created| format!("win32-process:{pid}:{created:016x}"))
}

pub fn snapshot_process_tree(
    root_pid: u32,
    run_id: &str,
) -> Result<Vec<RuntimeEvent>, CollectorError> {
    let processes = WindowsProcessCollector::enumerate_processes()?;
    let selected = WindowsProcessCollector::select_process_tree(&processes, root_pid)?;
    let timestamp_ms = WindowsProcessCollector::now_ms();
    let mut events = Vec::with_capacity(selected.len());

    for process in selected {
        let relationship = if process.pid == root_pid {
            "root"
        } else {
            "child"
        };
        let executable = process.name.clone();
        events.push(RuntimeEvent {
            id: format!("{run_id}-bootstrap-{}", process.pid),
            timestamp_ms,
            event_type: EventType::ProcessObserved,
            process: ProcessIdentity {
                pid: process.pid,
                executable: executable.clone(),
                command_line: None,
                parent_pid: Some(process.parent_pid).filter(|pid| *pid != 0),
            },
            subject: "process".to_string(),
            target: Some(executable),
            metadata: serde_json::json!({
                "root_pid": root_pid,
                "parent_pid": process.parent_pid,
                "depth": process.depth,
                "relationship": relationship,
                "thread_count": process.thread_count,
                "observation": "bootstrap",
                "process_instance_id": process_instance_id(process.pid, process.creation_time_100ns),
                "process_creation_time_100ns": process.creation_time_100ns,
                "identity_verified": process.creation_time_100ns.is_some(),
                "tree_membership_verified": process.tree_membership_verified
            }),
            source: "windows_process_watch".to_string(),
            sensitivity: Sensitivity::SystemMetadata,
        });
    }

    Ok(events)
}

pub fn wait_for_watchers(
    watcher: &WindowsProcessEventWatcher,
    timeout: Duration,
) -> Result<(), CollectorError> {
    let deadline = std::time::Instant::now() + timeout;
    let mut ready = BTreeSet::new();

    while ready.len() < 2 {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(CollectorError::new(
                "windows_process_watch",
                "Timed out waiting for Windows process event watchers to initialize.",
            ));
        }

        match watcher.control_receiver().recv_timeout(remaining) {
            Ok(ProcessWatchControl::Ready(source)) => {
                ready.insert(source);
            }
            Ok(ProcessWatchControl::Error(message)) => {
                return Err(CollectorError::new("windows_process_watch", message));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err(CollectorError::new(
                    "windows_process_watch",
                    "Timed out waiting for Windows process event watchers to initialize.",
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(CollectorError::new(
                    "windows_process_watch",
                    "Process watcher control channel disconnected during startup.",
                ));
            }
        }
    }

    Ok(())
}

fn windows_error(collector: &'static str, message: &str) -> CollectorError {
    let error = unsafe { GetLastError() };
    CollectorError::new(collector, format!("{message}. Windows error {error}."))
}

fn utf16_string(value: &[u16]) -> String {
    let end = value
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_observation_ids_do_not_collide_within_the_same_millisecond() {
        let first = process_observation_id(100, 10, 11, 1);
        let second = process_observation_id(100, 10, 11, 2);
        assert_ne!(first, second);
    }

    #[test]
    fn system_time_filetime_uses_windows_epoch_and_100ns_ticks() {
        let unix_epoch = system_time_filetime_100ns(UNIX_EPOCH).unwrap();
        assert_eq!(unix_epoch, WINDOWS_FILETIME_UNIX_EPOCH_OFFSET);
        let one_millisecond = UNIX_EPOCH + Duration::from_millis(1);
        assert_eq!(
            system_time_filetime_100ns(one_millisecond),
            Some(WINDOWS_FILETIME_UNIX_EPOCH_OFFSET + 10_000)
        );
    }

    #[test]
    fn process_snapshot_contains_the_current_test_process() {
        assert!(process_pid_is_present(std::process::id()).unwrap());
    }

    #[test]
    fn process_instance_id_changes_when_a_pid_is_reused() {
        assert_ne!(
            process_instance_id(42, Some(100)),
            process_instance_id(42, Some(200))
        );
        assert_eq!(process_instance_id(42, None), None);
    }

    #[test]
    fn filetime_conversion_round_trips_unix_milliseconds() {
        let unix_ms = 1_800_000_000_123_i64;
        let filetime = unix_ms_to_filetime_100ns(unix_ms).unwrap();
        assert_eq!(filetime_to_unix_ms(filetime), Some(unix_ms));
        assert_eq!(filetime_to_unix_ms(0), None);
    }

    #[test]
    fn watcher_startup_reports_a_disconnected_control_channel() {
        let (_sender, receiver) = mpsc::sync_channel(1);
        let (control_sender, control_receiver) = mpsc::channel();
        drop(control_sender);
        let watcher = WindowsProcessEventWatcher {
            receiver,
            control_receiver,
            queue_state: Arc::new(Mutex::new(ProcessEventQueueState::default())),
        };

        let error = wait_for_watchers(&watcher, Duration::from_millis(1))
            .expect_err("a disconnected control channel is not a timeout");
        assert!(error.message.contains("disconnected"));
    }

    #[test]
    fn wmi_lifecycle_notifications_preserve_time_created_filetime() {
        let start: ProcessStartTrace = serde_json::from_value(serde_json::json!({
            "TIME_CREATED": 116_444_736_000_000_000_u64,
            "ProcessId": 42,
            "ParentProcessId": 10,
            "ProcessName": "worker.exe"
        }))
        .expect("WMI start trace should deserialize");
        let exit: ProcessStopTrace = serde_json::from_value(serde_json::json!({
            "TIME_CREATED": 116_444_736_000_000_100_u64,
            "ProcessId": 42,
            "ParentProcessId": 10,
            "ProcessName": "worker.exe",
            "ExitStatus": 0
        }))
        .expect("WMI stop trace should deserialize");

        assert_eq!(start.time_created_100ns, Some(116_444_736_000_000_000));
        assert_eq!(exit.time_created_100ns, Some(116_444_736_000_000_100));
    }

    #[test]
    fn utf16_string_stops_at_null() {
        assert_eq!(
            utf16_string(&[b'A' as u16, b'B' as u16, 0, b'C' as u16]),
            "AB"
        );
    }

    #[test]
    fn selects_root_and_descendants() {
        let processes = vec![
            ProcessRecord {
                pid: 10,
                parent_pid: 1,
                name: "root.exe".into(),
                thread_count: 4,
                creation_time_100ns: Some(1000),
            },
            ProcessRecord {
                pid: 11,
                parent_pid: 10,
                name: "child.exe".into(),
                thread_count: 2,
                creation_time_100ns: Some(2000),
            },
            ProcessRecord {
                pid: 12,
                parent_pid: 11,
                name: "grandchild.exe".into(),
                thread_count: 1,
                creation_time_100ns: Some(3000),
            },
            ProcessRecord {
                pid: 20,
                parent_pid: 999,
                name: "other.exe".into(),
                thread_count: 1,
                creation_time_100ns: Some(4000),
            },
        ];

        let selected = WindowsProcessCollector::select_process_tree(&processes, 10).unwrap();

        assert_eq!(selected.len(), 3);
        assert_eq!(selected[0].pid, 10);
        assert_eq!(selected[0].depth, 0);
        assert_eq!(selected[1].pid, 11);
        assert_eq!(selected[1].depth, 1);
        assert_eq!(selected[2].pid, 12);
        assert_eq!(selected[2].depth, 2);
    }

    #[test]
    fn lifecycle_event_ids_are_run_scoped() {
        let start = ProcessStartTrace {
            time_created_100ns: Some(10_000),
            process_id: 11,
            parent_process_id: 10,
            process_name: "child.exe".into(),
        };

        let first = build_process_lifecycle_event("watch-a", 1, 10, 100, &start, 1, Some(9_000));
        let second = build_process_lifecycle_event("watch-b", 1, 10, 100, &start, 1, Some(9_000));

        assert_ne!(first.id, second.id);
        assert!(matches!(first.event_type, EventType::ProcessStart));
    }

    #[test]
    fn bounded_queue_counts_start_and_exit_drops_separately() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let queue_state = Mutex::new(ProcessEventQueueState::default());
        let start = ProcessWatchEvent::Start(ProcessStartTrace {
            time_created_100ns: Some(10_000),
            process_id: 8101,
            parent_process_id: 8100,
            process_name: "worker.exe".to_string(),
        });
        let exit = ProcessWatchEvent::Exit(ProcessStopTrace {
            time_created_100ns: Some(20_000),
            process_id: 8102,
            parent_process_id: 8100,
            process_name: "child.exe".to_string(),
            exit_status: 0,
        });

        assert!(try_send_process_event(&sender, &queue_state, start));
        assert!(try_send_process_event(&sender, &queue_state, exit));
        assert_eq!(receiver.try_iter().count(), 1);

        let exit = ProcessWatchEvent::Exit(ProcessStopTrace {
            time_created_100ns: Some(20_000),
            process_id: 8104,
            parent_process_id: 8100,
            process_name: "other.exe".to_string(),
            exit_status: 0,
        });
        let start = ProcessWatchEvent::Start(ProcessStartTrace {
            time_created_100ns: Some(10_000),
            process_id: 8105,
            parent_process_id: 8100,
            process_name: "another.exe".to_string(),
        });

        assert!(try_send_process_event(&sender, &queue_state, exit));
        assert!(try_send_process_event(&sender, &queue_state, start));
        assert_eq!(receiver.try_iter().count(), 1);

        let state = queue_state.lock().unwrap();
        assert_eq!(state.dropped.start_events, 1);
        assert_eq!(state.dropped.exit_events, 1);
    }

    #[test]
    fn full_queue_retains_the_earliest_dropped_start_fence_for_a_pid() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let queue_state = Arc::new(Mutex::new(ProcessEventQueueState::default()));
        let (_control_sender, control_receiver) = mpsc::channel();
        let watcher = WindowsProcessEventWatcher {
            receiver,
            control_receiver,
            queue_state: Arc::clone(&queue_state),
        };
        let queued = ProcessWatchEvent::Start(ProcessStartTrace {
            time_created_100ns: Some(100),
            process_id: 1,
            parent_process_id: 0,
            process_name: "queued.exe".to_string(),
        });
        let first_drop = ProcessWatchEvent::Start(ProcessStartTrace {
            time_created_100ns: Some(200),
            process_id: 42,
            parent_process_id: 10,
            process_name: "worker.exe".to_string(),
        });
        let second_drop = ProcessWatchEvent::Start(ProcessStartTrace {
            time_created_100ns: Some(300),
            process_id: 42,
            parent_process_id: 10,
            process_name: "worker.exe".to_string(),
        });

        assert!(try_send_process_event(&sender, &queue_state, queued,));
        assert!(try_send_process_event(&sender, &queue_state, first_drop,));
        assert!(try_send_process_event(&sender, &queue_state, second_drop,));
        assert_eq!(watcher.dropped_start_fence(42), Some(Some(200)));
        assert!(watcher.has_dropped_start_fence(42));
        assert!(!watcher.has_dropped_start_fence(99));
        assert_eq!(watcher.dropped_start_fence(99), None);
        assert_eq!(watcher.stop_event_collection().start_events, 2);
    }

    #[test]
    fn missing_dropped_start_time_makes_the_pid_fence_ambiguous() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let queue_state = Arc::new(Mutex::new(ProcessEventQueueState::default()));
        let (_control_sender, control_receiver) = mpsc::channel();
        let watcher = WindowsProcessEventWatcher {
            receiver,
            control_receiver,
            queue_state: Arc::clone(&queue_state),
        };
        let queued = ProcessWatchEvent::Exit(ProcessStopTrace {
            time_created_100ns: Some(10),
            process_id: 1,
            parent_process_id: 0,
            process_name: "queued.exe".to_string(),
            exit_status: 0,
        });
        let dropped = ProcessWatchEvent::Start(ProcessStartTrace {
            time_created_100ns: None,
            process_id: 42,
            parent_process_id: 10,
            process_name: "worker.exe".to_string(),
        });

        assert!(try_send_process_event(&sender, &queue_state, queued));
        assert!(try_send_process_event(&sender, &queue_state, dropped));
        assert_eq!(watcher.dropped_start_fence(42), Some(None));
    }

    #[test]
    fn dropped_start_fence_overflow_is_global_for_tracked_pid_checks_only() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let queue_state = Arc::new(Mutex::new(ProcessEventQueueState {
            dropped_start_fence_tracking_overflow: true,
            ..ProcessEventQueueState::default()
        }));
        let (_control_sender, control_receiver) = mpsc::channel();
        let watcher = WindowsProcessEventWatcher {
            receiver,
            control_receiver,
            queue_state,
        };

        assert_eq!(watcher.dropped_start_fence(42), Some(None));
        assert!(!watcher.has_dropped_start_fence(42));
        assert_eq!(
            watcher.stop_event_collection(),
            ProcessEventDropCounts::default()
        );
        drop(sender);
    }

    #[test]
    fn stopped_queue_rejects_late_events() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let queue_state = Mutex::new(ProcessEventQueueState::default());
        queue_state.lock().unwrap().stopped = true;
        let event = ProcessWatchEvent::Start(ProcessStartTrace {
            time_created_100ns: Some(10_000),
            process_id: 8103,
            parent_process_id: 8100,
            process_name: "late.exe".to_string(),
        });

        assert!(!try_send_process_event(&sender, &queue_state, event));
        assert_eq!(receiver.try_iter().count(), 0);
        assert_eq!(
            queue_state.lock().unwrap().dropped,
            ProcessEventDropCounts::default()
        );
    }

    #[test]
    fn watch_summary_records_queue_loss() {
        let event = build_process_watch_summary_event(
            "watch-8100-run",
            7,
            8100,
            8_100_000,
            900,
            ProcessEventDropCounts {
                start_events: 3,
                exit_events: 2,
            },
            4,
            3,
            2,
            1,
        );

        assert_eq!(event.subject, "watch_summary");
        assert_eq!(
            event.metadata["root_process_instance_id"],
            "win32-process:8100:00000000007b98a0"
        );
        assert_eq!(event.metadata["dropped_start_events"], 3);
        assert_eq!(event.metadata["dropped_exit_events"], 2);
        assert_eq!(event.metadata["unpersisted_events_at_stop"], 4);
        assert_eq!(event.metadata["unclassified_events"], 3);
        assert_eq!(event.metadata["reconciled_pid_reuse_events"], 2);
        assert_eq!(event.metadata["retired_process_instances_evicted"], 1);
    }

    #[test]
    fn process_instance_ids_differ_for_reused_pids() {
        assert_ne!(
            process_instance_id(42, Some(100)).as_deref(),
            process_instance_id(42, Some(200)).as_deref()
        );
        assert_eq!(process_instance_id(42, None), None);
    }

    #[test]
    fn child_with_non_monotonic_parent_creation_is_retained_as_unverified() {
        let processes = vec![
            ProcessRecord {
                pid: 10,
                parent_pid: 1,
                name: "root.exe".into(),
                thread_count: 4,
                creation_time_100ns: Some(100),
            },
            ProcessRecord {
                pid: 11,
                parent_pid: 10,
                name: "child.exe".into(),
                thread_count: 2,
                creation_time_100ns: Some(100),
            },
        ];

        let selected = WindowsProcessCollector::select_process_tree(&processes, 10)
            .expect("ambiguous descendants should remain visible");
        assert_eq!(selected.len(), 2);
        assert!(selected[0].tree_membership_verified);
        assert!(!selected[1].tree_membership_verified);
    }

    #[test]
    fn parent_created_after_child_cannot_classify_descendant() {
        let processes = vec![
            ProcessRecord {
                pid: 10,
                parent_pid: 1,
                name: "root.exe".into(),
                thread_count: 4,
                creation_time_100ns: Some(200),
            },
            ProcessRecord {
                pid: 11,
                parent_pid: 10,
                name: "child.exe".into(),
                thread_count: 2,
                creation_time_100ns: Some(100),
            },
        ];
        assert!(classify_process_depth_for_instance(&processes, 10, 200, 11).is_err());
    }

    #[test]
    fn missing_root_is_an_error() {
        let processes = vec![ProcessRecord {
            pid: 10,
            parent_pid: 1,
            name: "root.exe".into(),
            thread_count: 1,
            creation_time_100ns: Some(8000),
        }];

        let result = WindowsProcessCollector::select_process_tree(&processes, 99);
        assert!(result.is_err());
    }

    #[test]
    #[ignore = "requires WMI process-event access; run this test alone"]
    fn live_wmi_process_start_and_exit_are_observed() {
        use std::process::Command;
        let watcher = WindowsProcessEventWatcher::start();
        wait_for_watchers(&watcher, Duration::from_secs(15))
            .expect("WMI start and stop subscriptions should become ready");
        let mut child = Command::new("cmd.exe")
            .args(["/C", "ping -n 3 127.0.0.1 >NUL"])
            .spawn()
            .expect("start child process");
        let child_pid = child.id();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut saw_start = false;
        let mut saw_exit = false;

        while std::time::Instant::now() < deadline && !(saw_start && saw_exit) {
            match watcher.receiver().recv_timeout(Duration::from_millis(250)) {
                Ok(ProcessWatchEvent::Start(event)) if event.process_id == child_pid => {
                    assert!(event.time_created_100ns.is_some());
                    saw_start = true;
                }
                Ok(ProcessWatchEvent::Exit(event)) if event.process_id == child_pid => {
                    assert!(event.time_created_100ns.is_some());
                    saw_exit = true;
                }
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let status = child.wait().expect("wait for child process");
        watcher.stop_event_collection();

        assert!(status.success(), "child process should exit successfully");
        assert!(saw_start, "WMI did not report the child start event");
        assert!(saw_exit, "WMI did not report the child exit event");
    }
}

#[cfg(test)]
mod process_instance_tests {
    use super::{classify_process_depth_for_instance, process_instance_id, ProcessRecord};

    fn process(pid: u32, parent_pid: u32, created: u64) -> ProcessRecord {
        ProcessRecord {
            pid,
            parent_pid,
            name: format!("p{pid}.exe"),
            thread_count: 1,
            creation_time_100ns: Some(created),
        }
    }

    #[test]
    fn process_instance_id_is_stable_for_the_same_creation_filetime() {
        assert_eq!(
            process_instance_id(42, Some(0x1234)),
            Some("win32-process:42:0000000000001234".to_string())
        );
        assert_ne!(
            process_instance_id(42, Some(10)),
            process_instance_id(42, Some(11))
        );
        assert_ne!(
            process_instance_id(42, Some(10)),
            process_instance_id(43, Some(10))
        );
        assert_eq!(process_instance_id(42, None), None);
    }

    #[test]
    fn tree_classification_requires_the_original_root_instance() {
        let processes = vec![process(10, 1, 100), process(11, 10, 200)];
        assert_eq!(
            classify_process_depth_for_instance(&processes, 10, 100, 11).unwrap(),
            Some(1)
        );
        assert!(classify_process_depth_for_instance(&processes, 10, 101, 11).is_err());
    }

    #[test]
    fn tree_classification_filters_a_process_outside_the_selected_tree() {
        let processes = vec![
            process(1, 0, 50),
            process(10, 1, 100),
            process(11, 10, 200),
            process(99, 1, 250),
        ];
        assert_eq!(
            classify_process_depth_for_instance(&processes, 10, 100, 99).unwrap(),
            None
        );
    }

    #[test]
    fn tree_classification_rejects_an_incomplete_parent_chain() {
        let processes = vec![process(10, 1, 100), process(99, 404, 250)];
        assert!(classify_process_depth_for_instance(&processes, 10, 100, 99).is_err());
    }

    #[test]
    fn tree_classification_rejects_a_reused_parent_pid() {
        let processes = vec![
            process(10, 1, 100),
            process(11, 10, 200),
            process(12, 11, 150),
        ];
        assert!(classify_process_depth_for_instance(&processes, 10, 100, 12).is_err());
    }
}
