# TraceFact

TraceFact is a local runtime observability tool. It records application runtime metadata in SQLite and compares later observations with named Runtime Passport baselines. The Rust application provides a command-line interface and a local web interface.

## Current state

TraceFact provides a local CLI, SQLite storage, an HTTP API bound to IPv4 loopback, and a TypeScript web interface. The process, TCP, filesystem, and loaded module collectors are available only on Windows. The Ubuntu CI job checks the configured build and automated tests; it does not establish support for live Linux collectors.

`tracefact process <pid>` takes a snapshot of a selected process tree, including its loaded module inventory, builds a Runtime Passport, and saves the result locally.

`tracefact watch <pid>` observes the selected process tree. It records process start and exit events, saves them to SQLite, and finalizes the run with an updated Runtime Passport. The process observer records process IDs, parent process IDs, process names, thread counts, and each process's position in the selected tree. It does not collect command lines. Its WMI event queue holds up to 4,096 lifecycle events; overflow and events left queued at shutdown appear in a process watch summary. Process set comparison is skipped when the summary reports loss or when an older run has no summary.

The process watch command also includes an experimental TCP observer. It records connection metadata for processes in the selected tree, including endpoint addresses and ports. It does not store network payloads. Each finalized process watch run stores a network coverage summary, including queue drops, incomplete TCP records, attribution outcomes, and persistence counts. Network comparison is skipped unless the summary proves complete coverage. The network observer requires an Administrator PowerShell and remains subject to Windows permission and ETW session constraints.

`tracefact watch-files <directory> [duration_seconds]` watches a selected directory tree on Windows. It records a bounded initial inventory and later create, modify, rename, and remove notifications. It does not read file contents and cannot attribute file changes to a process. Inventory truncation, unreadable entries, dropped notifications, and ambiguous directory changes are represented as coverage limitations. The absolute selected root is stored in the run metadata; event paths are relative to that root.

`tracefact inspect <run_id|latest> --policy [report.json]` evaluates recorded loaded module paths against deterministic review rules. The path rules flag modules under `X:\Users\<user>\Downloads`, `X:\Users\<user>\AppData\Local\Temp`, `X:\Windows\Temp`, or `X:\Temp`, where `X:` is a drive letter. They do not match UNC network shares or similarly named folders elsewhere in a path. Findings link to the original module event and remain review signals; they are not malware verdicts.

The policy report also checks file metadata for supported local Windows module paths when the policy command runs. It records whether the path currently resolves to a regular file, the file size, and its modification timestamp. It flags missing paths, paths that are not regular files, and empty files. Access failures and paths that cannot be checked remain visible as incomplete file evidence. The JSON report includes one `module_files` record for every stored loaded module event, with the original source event ID and process attribution. The report separates collector inventory completeness, path policy coverage, and file evidence coverage. `latest` selects the latest completed run of any type; use an explicit process snapshot run ID when the latest run has no module inventory.

File metadata is checked at policy inspection time, not at module load time. A file may have moved or changed after the snapshot. The check does not read file contents, calculate hashes, verify digital signatures, identify publishers, inspect PE versions or ACLs, or inspect the image loaded in memory. The module snapshot records which libraries were observed in each process; it does not record loader dependency edges or build an import or dependency graph. Explicit UNC paths are skipped. Drive letter paths still use Windows filesystem resolution and may refer to mapped volumes or aliased parent directories; review those paths before running policy inspection on untrusted evidence. The check does not follow links for the final path component; parent components and mapped drives still use Windows path resolution. Other operating systems report file metadata inspection as unsupported rather than treating Windows paths as missing.

TraceFact stores named Runtime Passport baselines and compares a later completed run against a baseline when scope, collector provenance, and coverage allow it. Supported observation categories include processes, network targets, filesystem paths, and loaded libraries, subject to each collector's completeness checks. A `not_observed` finding does not prove that behavior stopped.

The local web interface is served by the Rust `tracefact_ui` binary. It provides a dashboard and views for saved runs and their events, Runtime Passports, named baselines, baseline comparisons, and policy results. The server binds to IPv4 loopback on an ephemeral port and prints the local URL at startup. Its API is read-only and accepts only `GET` and `HEAD` requests. The interface and API work locally and do not require a cloud service, account, or LLM. Build the TypeScript frontend before starting the UI server.

## Try it

Build the project with Cargo. Run the commands separately; do not paste them as one script. Process observation, TCP observation, and directory watching require Windows. For a comparison, capture the baseline and later run using the same observation mode for the same application.

```text
tracefact doctor
tracefact process <pid>
tracefact watch <pid>
tracefact watch <pid> --duration 300
tracefact watch-files "C:\\Path With Spaces\\Folder"
tracefact watch-files "C:\\Path With Spaces\\Folder" 300
tracefact history
tracefact inspect latest
tracefact export latest tracefact-evidence.json
tracefact baseline save "desktop stable" <completed_run_id>
tracefact baseline list
tracefact baseline inspect "desktop stable"
tracefact baseline export "desktop stable" desktop-baseline.json
tracefact compare "desktop stable" <later_completed_run_id>
tracefact compare "desktop stable" <later_completed_run_id> comparison.json
tracefact inspect latest --policy
tracefact inspect <completed_process_run_id> --policy module-policy.json
```

The process command saves a snapshot. The process watch command keeps listening until the root process exits or you stop the run with Ctrl+C. The filesystem watch command stops when its duration expires or you stop it with Ctrl+C. The export command writes a standalone JSON evidence bundle for a finalized run and refuses to overwrite an existing path. History lists saved runs and their lifecycle status (`running`, `completed`, `interrupted`, or `failed`). Inspect shows the stored events, final status, and Runtime Passport. A run stopped with Ctrl+C is marked interrupted; a run whose root process exits normally is completed; an observer or persistence error is reported as failed when the final state can be written.

Interrupted-run recovery is available through the main CLI:

```text
tracefact recover <run_id> --confirm-stopped
```

The exact `--confirm-stopped` flag is an operator assertion that the original TraceFact collector process has stopped. TraceFact cannot independently verify that assertion. Recovery only finalizes an open `running` record with no end timestamp, preserves its stored events, rebuilds its Runtime Passport, and marks the run `interrupted`. Recovered runs remain incomplete evidence and cannot become completed baselines or comparison inputs. The standalone `tracefact_recover <run_id> --confirm-stopped` executable remains available as a compatibility alternative.

Comparisons require completed runs. Snapshot and watch runs have different observation scopes, so comparisons of their behavior sets are skipped. `latest` selects the latest completed run, which may still be the baseline's source run if no later run has been recorded. A run cannot be compared with its own baseline source. Findings link to stored event IDs where possible. The report describes differences in stored observations, not proof of malicious behavior.

Run the Windows process watcher and TCP observer from an Administrator PowerShell. Windows may reject WMI event subscriptions or kernel network tracing when the process lacks the required permissions. A network tracing session can also fail if another kernel tracing session is active.

Build the TypeScript frontend and start the local web interface from the repository root:

```powershell
npm --prefix .\web install --no-package-lock --no-audit --no-fund
npm --prefix .\web run build
cargo run --bin tracefact_ui
```

On Linux, use the equivalent paths:

```bash
npm --prefix ./web install --no-package-lock --no-audit --no-fund
npm --prefix ./web run build
cargo run --bin tracefact_ui
```

The UI server prints a URL similar to `http://127.0.0.1:<port>`. Open the exact URL printed by the process. The port is selected at startup; do not assume a fixed port.

A repeatable synthetic demo creates a temporary local database, saves a sample run, inspects the run, exports an evidence bundle, and calculates its SHA-256 checksum. Build all binaries before running it:

```powershell
cargo build --bins
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1
```

Pass `-Cleanup` to the PowerShell script to remove its temporary demo data after the export and checksum are produced.

On Linux:

```bash
cargo build --bins
bash ./scripts/run_demo.sh
```

Pass `--cleanup` to the Bash script to remove its temporary demo data. The demo uses synthetic events; it does not exercise live operating system collectors. The generated evidence is for demonstrating inspection and export, not for representing observed behavior on the host.

The GitHub Actions workflow at `.github/workflows/rust.yml` runs on pushes and pull requests targeting `main`. Its Windows and Ubuntu matrix builds the TypeScript UI, checks Rust formatting and compilation, runs the Rust tests, builds debug and release binaries, and runs the synthetic demo on each platform. The workflow declares `contents: read` permissions. Check the Actions tab for the result of each run. A configured Ubuntu job does not mean the Windows collectors are supported on Linux.

## Privacy

TraceFact keeps its database on the user's machine. It does not need an account, cloud service, API key, or telemetry. Application payloads are not collected. Process command lines are not collected. The filesystem watcher does not open or read file contents. The local UI server binds only to IPv4 loopback and exposes routes for inspection; it does not provide a remote service or a write API.

Stored observations can still contain sensitive metadata:
- Process IDs, parent process IDs, executable names, and thread counts.
- Network endpoint addresses and ports.
- Loaded module names and paths.
- Module file sizes and modification times recorded during policy inspection.
- The absolute selected filesystem root and paths relative to that root.

Evidence, baseline, comparison, and module policy reports can contain this metadata. Review exported files before sharing them. Module policy checks do not verify hashes, signatures, publisher identity, file versions, ACLs, or loaded image contents. Path aliases such as junctions and symbolic links are not independently authenticated. On Linux and macOS, TraceFact restricts its data directory to mode `0700`, the database file to `0600`, and uses a `0077` creation mask for SQLite sidecars, the emergency reserve, and newly created JSON exports. On Windows, TraceFact relies on inherited profile and destination directory ACLs; it does not rewrite them. Existing export files are not changed.

Missing events are not evidence that a behavior did not occur. Review collector coverage and limitations before treating a Runtime Passport as a complete record.

## SQLite storage limits

TraceFact applies two configurable safeguards to its local SQLite database:

* It retains up to 500 runs by default. When a new run is saved, the oldest eligible runs are deleted with their events and Passports.
* SQLite limits the main database file to 1 GiB by default. The page limit does not cap SQLite rollback journals, WAL files, or shared memory sidecars; `tracefact doctor` includes existing sidecars in its disk usage figure.

These are starting defaults, not workload guarantees. Measure a representative observation period with `tracefact doctor` and adjust the limits to match the applications and event rates you actually monitor.

Retention never deletes an active run, a run referenced by a named baseline, the latest run, or the latest completed run. Cleanup runs in a transaction and may remove eligible completed history while another run is active; it never deletes that active run. Run reads load the run, Passport, and events within one read transaction. Connections wait up to five seconds after an `SQLITE_BUSY` result before returning a lock error; if a cleanup still cannot commit, its transaction rolls back rather than leaving a partial deletion. If protected runs alone exceed the configured run target, TraceFact keeps them all and reports the actual count in `tracefact doctor`. Saved baselines are never removed by automatic retention. Save a named baseline for any completed run that must remain available as a comparison source.

On Linux, `XDG_DATA_HOME` must be an absolute path. Relative values are rejected rather than placing the database under the current working directory.

Configure the limits with environment variables before starting TraceFact:

* `TRACEFACT_MAX_RUNS` changes the retained run target. Set it to `0` to disable automatic run cleanup.
* `TRACEFACT_MAX_DATABASE_MB` changes the SQLite page limit in MiB. Set it to `0` to disable the page limit.

`tracefact doctor` reports total database and sidecar usage, the effective main database page limit, the run retention target, protected run count, and emergency reserve size. If an existing database already exceeds a newly configured limit, SQLite cannot lower the effective cap below its current page count. Deleting old runs frees pages for reuse; it does not shrink the database file automatically.

When SQLite returns `SQLITE_FULL`, TraceFact releases its 1 MiB emergency reserve, removes eligible unpinned history one complete run per transaction, and retries the failed write once. Each cleanup transaction deletes one complete run. This limits journal work and prevents a failed delete from leaving a partially removed run. Emergency cleanup can remove history even when the run count is below its normal target, but it never removes active runs, baseline sources, the latest run, or the latest completed run. Set `TRACEFACT_MAX_RUNS=0` to disable both normal and emergency automatic cleanup. The `SQLITE_FULL` error can mean either that the filesystem is full or that the configured SQLite page limit has been reached; releasing the reserve does not override that page limit. If a run's final Passport still cannot be stored, TraceFact makes a final attempt to mark the run `failed` without replacing its previous Passport. If the database cannot accept even that update, the run may remain `running` and needs manual recovery.

## Resource use

The collectors use bounded queues and inventories. The figures below are targets, not measured guarantees:

* Less than 30 to 50 MB RAM while idle.
* Less than 1 to 2 percent CPU during normal observation.

Measure representative workloads before treating these targets as achieved.

## Project layout

```text
.github/
  workflows/
schema/
  migrations/
src/
  analysis/
  api/
  bin/
    tracefact_demo.rs
    tracefact_ui.rs
  collectors/
  commands/
    policy.rs
  model/
  storage/
web/
  src/
  index.html
  app.css
scripts/
examples/
demo/
```

## License

TraceFact is released under the Apache License 2.0. See `LICENSE` and `NOTICE`.
