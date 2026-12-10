type Run = {
  run_id: string;
  application: string;
  started_at_ms: number;
  ended_at_ms: number | null;
  status: string;
  event_count: number;
};
type Baseline = {
  name: string;
  application: string;
  created_at_ms: number;
  source_run_id: string;
  event_count: number | null;
  collector_sources: string[];
};
type PageInfo = { total: number; limit: number; offset: number; returned: number; has_more: boolean };
type EventRow = {
  event_id: string;
  timestamp_ms: number;
  event_type: string;
  pid: number | null;
  executable: string | null;
  subject: string | null;
  target: string | null;
  metadata: unknown;
  source: string;
  sensitivity: string;
};
type ApiError = { error?: { code?: string; message?: string } };

function requiredElement<T extends HTMLElement>(selector: string): T {
  const node = document.querySelector<T>(selector);
  if (!node) throw new Error(`TraceFact UI is missing ${selector}.`);
  return node;
}

const root = requiredElement<HTMLElement>("#app");
const title = requiredElement<HTMLElement>("#page-title");
const connectionLabel = requiredElement<HTMLElement>("#connection-label");
const nav = requiredElement<HTMLElement>("#navigation");

let currentPage = "dashboard";
let selectedRun: string | null = null;
let runOffset = 0;
let eventOffset = 0;
let eventTypeFilter = "";
let eventSourceFilter = "";
let activeRunTab = "events";

function element<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, content?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content !== undefined) node.textContent = content;
  return node;
}

function button(label: string, action: () => void, secondary = false): HTMLButtonElement {
  const node = element("button", secondary ? "button secondary" : "button", label);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}

async function api<T>(path: string): Promise<T> {
  const response = await fetch(path, { method: "GET", credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } });
  const body = await response.json() as T & ApiError;
  if (!response.ok) {
    throw new Error(body.error?.message ?? `Request returned HTTP ${response.status}.`);
  }
  return body;
}

function showError(error: unknown): void {
  root.replaceChildren(element("div", "notice warning", error instanceof Error ? error.message : "The request could not be completed."));
}

function formatDate(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Invalid timestamp" : date.toLocaleString();
}

function statusPill(status: string): HTMLElement {
  return element("span", `pill ${status.toLowerCase()}`, status.replaceAll("_", " "));
}

function sectionHeading(heading: string, hint?: string): HTMLElement {
  const wrap = element("div", "section-head");
  const text = element("div");
  text.append(element("h2", undefined, heading));
  if (hint) text.append(element("p", undefined, hint));
  wrap.append(text);
  return wrap;
}

function metric(label: string, value: string | number, hint: string): HTMLElement {
  const card = element("article", "metric");
  card.append(element("div", "label", label));
  card.append(element("div", "value", String(value)));
  card.append(element("div", "hint", hint));
  return card;
}

function table(headers: string[], rows: HTMLElement[][]): HTMLElement {
  const wrap = element("div", "table-wrap");
  const tableNode = element("table");
  const thead = element("thead");
  const headerRow = element("tr");
  for (const label of headers) headerRow.append(element("th", undefined, label));
  thead.append(headerRow);
  const tbody = element("tbody");
  for (const cells of rows) {
    const tr = element("tr");
    tr.append(...cells);
    tbody.append(tr);
  }
  tableNode.append(thead, tbody);
  wrap.append(tableNode);
  return wrap;
}

function cell(value: string | number | null | undefined): HTMLElement {
  return element("td", undefined, value === null || value === undefined || value === "" ? "-" : String(value));
}

function pagination(info: PageInfo, onPrevious: () => void, onNext: () => void): HTMLElement {
  const wrap = element("div", "pagination");
  const start = info.total === 0 ? 0 : info.offset + 1;
  const end = info.offset + info.returned;
  wrap.append(element("span", undefined, `${start}-${end} of ${info.total}`));
  const previous = button("Previous", onPrevious, true);
  const next = button("Next", onNext, true);
  previous.disabled = info.offset === 0;
  next.disabled = !info.has_more;
  wrap.append(previous, next);
  return wrap;
}

function openPage(page: string): void {
  currentPage = page;
  selectedRun = null;
  for (const item of Array.from(nav.querySelectorAll<HTMLButtonElement>("[data-page]"))) {
    item.classList.toggle("active", item.dataset.page === page);
  }
  void render();
}

nav.addEventListener("click", (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  const item = target.closest<HTMLButtonElement>("[data-page]");
  if (item?.dataset.page) openPage(item.dataset.page);
});

function detail(label: string, value: string): HTMLElement {
  const block = element("div", "detail-item");
  block.append(element("div", "label", label), element("div", "value", value));
  return block;
}

function jsonBlock(value: unknown): HTMLElement {
  const pre = element("pre", "json");
  pre.textContent = JSON.stringify(value, null, 2);
  return pre;
}

async function render(): Promise<void> {
  if (selectedRun) {
    title.textContent = "Run details";
    await renderRun(selectedRun);
    return;
  }
  const labels: Record<string, string> = { dashboard: "Overview", runs: "Runs", baselines: "Baselines", comparison: "Behaviour comparison" };
  title.textContent = labels[currentPage] ?? "Overview";
  try {
    if (currentPage === "dashboard") await renderDashboard();
    else if (currentPage === "runs") await renderRuns();
    else if (currentPage === "baselines") await renderBaselines();
    else if (currentPage === "comparison") await renderComparison();
    else await renderDashboard();
  } catch (error) {
    showError(error);
  }
}

async function renderDashboard(): Promise<void> {
  root.replaceChildren(element("div", "loading", "Loading saved runs and baselines..."));
  const [health, runResponse, baselineResponse] = await Promise.all([
    api<{ status: string; storage: string }>("/api/health"),
    api<{ runs: Run[]; pagination: PageInfo }>("/api/runs?limit=8"),
    api<{ baselines: Baseline[]; pagination: PageInfo }>("/api/baselines?limit=200"),
  ]);
  connectionLabel.textContent = health.storage === "ready" ? "Local database connected" : "Storage unavailable";
  connectionLabel.previousElementSibling?.classList.toggle("ready", health.storage === "ready");
  const grid = element("div", "grid");
  grid.append(
    metric("Saved runs", runResponse.pagination.total, "Stored runtime observations"),
    metric("Named baselines", baselineResponse.pagination.total, "Local Runtime Passport references"),
    metric("Recent events", runResponse.runs.reduce((sum, run) => sum + run.event_count, 0), "Across the runs shown below"),
    metric("Coverage", "Per run", "Inspect recorded scope and collector limitations"),
  );
  const heading = sectionHeading("Recent runs", "Select a run to inspect its metadata, events, Passport and policy evidence");
  const rows = runResponse.runs.map((run) => {
    const tr = [cell(run.application), cell(formatDate(run.started_at_ms)), cell(run.event_count), cell(run.run_id)];
    const status = element("td");
    status.append(statusPill(run.status));
    tr.splice(1, 0, status);
    const row = tr;
    row[0].classList.add("nowrap");
    row[0].setAttribute("aria-label", `Open ${run.run_id}`);
    row.forEach((item) => item.classList.add("nowrap"));
    const clickable = element("td");
    clickable.append(button("Inspect", () => { selectedRun = run.run_id; activeRunTab = "events"; eventOffset = 0; void render(); }, true));
    row.push(clickable);
    return row;
  });
  const tableNode = table(["Application", "Status", "Started", "Events", "Run ID", ""], rows);
  root.replaceChildren(grid, heading, tableNode);
  if (runResponse.runs.length === 0) root.append(element("div", "empty", "No saved runs are available yet. Use the TraceFact CLI to collect a run."));
}

async function renderRuns(): Promise<void> {
  root.replaceChildren(element("div", "loading", "Loading saved runs..."));
  const response = await api<{ runs: Run[]; pagination: PageInfo }>(`/api/runs?limit=50&offset=${runOffset}`);
  const rows = response.runs.map((run) => {
    const status = element("td"); status.append(statusPill(run.status));
    const action = element("td"); action.append(button("Inspect", () => { selectedRun = run.run_id; eventOffset = 0; activeRunTab = "events"; void render(); }, true));
    return [cell(run.application), status, cell(formatDate(run.started_at_ms)), cell(run.ended_at_ms === null ? "Not finalized" : formatDate(run.ended_at_ms)), cell(run.event_count), cell(run.run_id), action];
  });
  root.replaceChildren(sectionHeading("Saved runs", "Run records are read from the local SQLite database."), table(["Application", "Status", "Started", "Ended", "Events", "Run ID", ""], rows));
  root.append(pagination(response.pagination, () => { runOffset = Math.max(0,runOffset - 50); void renderRuns().catch(showError); }, () => { runOffset += 50; void renderRuns().catch(showError); }));
  if (response.runs.length === 0) root.append(element("div", "empty", "No runs found for this page."));
}

async function renderRun(runId: string): Promise<void> {
  root.replaceChildren(element("div", "loading", "Loading run evidence..."));
  const [response, eventsResponse] = await Promise.all([
    api<{ run: Run & { schema_version: string }; passport: unknown; event_type_counts: Record<string, number>; collector_sources: { source: string; event_count: number }[]; evidence_summary: unknown; coverage_note: string }>(`/api/runs/${encodeURIComponent(runId)}`),
    activeRunTab === "events" ? api<{ events: EventRow[]; pagination: PageInfo }>(eventUrl(runId)) : Promise.resolve(null),
  ]);
  const run = response.run;
  const summary = element("div", "detail-grid");
  summary.append(
    detail("Application",run.application),
    detail("Status",run.status),
    detail("Run ID",run.run_id),
    detail("Schema version",run.schema_version),
    detail("Started",formatDate(run.started_at_ms)),
    detail("Ended",formatDate(run.ended_at_ms)),
    detail("Stored events",String(run.event_count)),
    detail("Collector sources",response.collector_sources.map((source) => `${source.source} (${source.event_count})`).join(", ") || "No source recorded"),
  );
  const tabs = element("div", "tabs");
  for (const tab of ["events","passport","policy"]) {
    const item = element("button", `tab ${activeRunTab === tab ? "active" : ""}`, tab === "events" ? "Events" : tab === "passport" ? "Runtime Passport" : "Policy analysis");
    item.type = "button";
    item.addEventListener("click", () => { activeRunTab = tab; void renderRun(runId).catch(showError); });
    tabs.append(item);
  }
  const parts: Node[] = [summary, element("div", "notice", response.coverage_note), sectionHeading("Recorded coverage and limitations", "The assessment is derived from saved event evidence; unavailable coverage is kept distinct from a negative observation."), jsonBlock(response.evidence_summary), tabs];
  if (activeRunTab === "events" && eventsResponse) {
    const filters = element("div", "toolbar");
    const type = element("input", "field") as HTMLInputElement; type.placeholder = "Filter by event type"; type.value = eventTypeFilter;
    const source = element("input", "field") as HTMLInputElement; source.placeholder = "Filter by collector source"; source.value = eventSourceFilter;
    filters.append(type,source,button("Apply filters",() => { eventTypeFilter=type.value.trim(); eventSourceFilter=source.value.trim(); eventOffset=0; void renderRun(runId).catch(showError); },true));
    parts.push(filters);
    const eventRows = eventsResponse.events.map((event) => [cell(formatDate(event.timestamp_ms)),cell(event.event_type),cell(event.pid),cell(event.executable),cell(event.subject),cell(event.target),cell(event.source),cell(event.event_id)]);
    parts.push(table(["Timestamp","Type","PID","Executable","Subject","Target","Source","Event ID"],eventRows));
    const pager = pagination(eventsResponse.pagination,() => {eventOffset=Math.max(0,eventOffset-100);void renderRun(runId).catch(showError);},() => {eventOffset+=100;void renderRun(runId).catch(showError);});
    parts.push(pager);
    const eventHead = sectionHeading("Recorded events", "Rows preserve original event IDs and collector provenance.");
    parts.unshift(eventHead);
  } else if (activeRunTab === "passport") {
    parts.push(sectionHeading("Saved Runtime Passport"),jsonBlock(response.passport),sectionHeading("Event type counts"),jsonBlock(response.event_type_counts));
  } else if (activeRunTab === "policy") {
    const policyResponse = await api<{policy: Record<string, unknown>}>(`/api/runs/${encodeURIComponent(runId)}/policy`);
    parts.push(sectionHeading("Module policy report", "Path matches are review signals, not malware verdicts."),jsonBlock(policyResponse.policy));
  }
  const back = button("Back to runs",() => { selectedRun=null; currentPage="runs"; void render(); },true);
  root.replaceChildren(back,...parts);
}

function eventUrl(runId: string): string {
  const query = new URLSearchParams({limit:"100",offset:String(eventOffset)});
  if (eventTypeFilter) query.set("type",eventTypeFilter);
  if (eventSourceFilter) query.set("source",eventSourceFilter);
  return `/api/runs/${encodeURIComponent(runId)}/events?${query.toString()}`;
}

async function renderBaselines(): Promise<void> {
  root.replaceChildren(element("div", "loading", "Loading named baselines..."));
  const response = await api<{baselines:Baseline[];pagination:PageInfo}>("/api/baselines?limit=200");
  const rows = response.baselines.map((baseline) => {
    const action = element("td"); action.append(button("Inspect",() => {void showBaseline(baseline.name).catch(showError);},true));
    return [cell(baseline.name),cell(baseline.application),cell(formatDate(baseline.created_at_ms)),cell(baseline.event_count),cell(baseline.source_run_id),action];
  });
  root.replaceChildren(sectionHeading("Named baselines", "Baselines are preserved local references. Create and manage them through the CLI."),table(["Name","Application","Created","Events","Source run",""],rows));
  if (response.baselines.length === 0) root.append(element("div","empty","No named baselines exist yet. Save one with the TraceFact CLI."));
}

async function showBaseline(name: string): Promise<void> {
  title.textContent = "Baseline details";
  root.replaceChildren(element("div","loading","Loading baseline..."));
  const response = await api<{baseline:unknown}>(`/api/baselines/${encodeURIComponent(name)}`);
  const back = button("Back to baselines",() => {currentPage="baselines";void render();},true);
  root.replaceChildren(back,sectionHeading(name,"Stored Runtime Passport baseline and its original scope and coverage."),jsonBlock(response.baseline));
}

async function renderComparison(): Promise<void> {
  root.replaceChildren(element("div","loading","Loading eligible run and baseline choices..."));
  const [baselines,runs] = await Promise.all([
    api<{baselines:Baseline[]}>("/api/baselines?limit=200"),
    api<{runs:Run[]}>("/api/runs?limit=200&status=completed"),
  ]);
  const form = element("form","panel");
  form.append(element("h2",undefined,"Compare a completed run"),element("p","muted","The comparison uses TraceFact's existing deterministic baseline analysis."));
  const baselineSelect = element("select","field") as HTMLSelectElement;
  baselineSelect.setAttribute("aria-label","Baseline");
  baselineSelect.append(new Option("Select baseline",""));
  for (const baseline of baselines.baselines) baselineSelect.append(new Option(`${baseline.name} - ${baseline.application}`,baseline.name));
  const runSelect = element("select","field") as HTMLSelectElement;
  runSelect.setAttribute("aria-label","Current run");
  runSelect.append(new Option("Select completed run",""));
  for (const run of runs.runs) runSelect.append(new Option(`${run.application} - ${run.run_id}`,run.run_id));
  const submit = button("Run comparison",() => undefined);
  submit.type = "submit";
  const controls = element("div","toolbar"); controls.append(baselineSelect,runSelect,submit);
  const output = element("div");
  form.addEventListener("submit",async (event) => {
    event.preventDefault();
    if (!baselineSelect.value || !runSelect.value) { output.replaceChildren(element("div","notice warning","Choose both a baseline and a completed run.")); return; }
    output.replaceChildren(element("div","loading","Comparing recorded evidence..."));
    try {
      const query = new URLSearchParams({baseline:baselineSelect.value,run_id:runSelect.value});
      const result = await api<{comparison:Record<string,unknown>}>(`/api/comparisons?${query.toString()}`);
      output.replaceChildren(sectionHeading("Comparison result","Read the findings together with scope, provenance and coverage changes."),jsonBlock(result.comparison));
    } catch (error) { output.replaceChildren(element("div","notice warning",error instanceof Error ? error.message : "Comparison could not be completed.")); }
  });
  form.append(controls);
  root.replaceChildren(sectionHeading("Behaviour comparison","Missing observations are represented as not_observed, never as proof of removal."),form,output);
  if (baselines.baselines.length === 0 || runs.runs.length === 0) root.append(element("div","notice warning","A comparison requires at least one named baseline and one completed run."));
}

async function startup(): Promise<void> {
  try {
    const health = await api<{storage:string}>("/api/health");
    connectionLabel.textContent = health.storage === "ready" ? "Local database connected" : "Storage unavailable";
    connectionLabel.previousElementSibling?.classList.toggle("ready",health.storage === "ready");
  } catch (error) {
    connectionLabel.textContent = "API unavailable";
    showError(error);
    return;
  }
  await render();
}

void startup();
