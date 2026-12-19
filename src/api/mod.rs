use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::{analysis, policy, storage};

const DEFAULT_RUN_LIMIT: u32 = 50;
const MAX_RUN_LIMIT: u32 = 200;
const DEFAULT_EVENT_LIMIT: u32 = 100;
const MAX_EVENT_LIMIT: u32 = 500;
const DEFAULT_BASELINE_LIMIT: u32 = 50;
const MAX_BASELINE_LIMIT: u32 = 200;
const MAX_COMPARISON_EVENTS: i64 = 100_000;
const MAX_REQUEST_LINE: usize = 8 * 1024;
const MAX_HEADER_LINE: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_QUERY_BYTES: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
const MAX_FRONTEND_ASSET_BYTES: usize = 5 * 1024 * 1024;

const FRONTEND_INDEX: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/web/index.html"));
const FRONTEND_CSS: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/web/app.css"));
const FRONTEND_SCRIPT: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/web/dist/app.js"));

#[derive(Debug)]
struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    cache_control: &'static str,
}

impl HttpResponse {
    fn json(status: u16, body: Value) -> Self {
        let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| {
            br#"{"error":{"code":"serialization_error","message":"The response could not be serialized."}}"#.to_vec()
        });
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: bytes,
            cache_control: "no-store",
        }
    }

    fn text(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            cache_control: "no-store",
        }
    }

    fn error(status: u16, code: &'static str, message: &'static str) -> Self {
        Self::json(status, json!({"error": {"code": code, "message": message}}))
    }
}

pub fn serve() -> Result<(), String> {
    let frontend = frontend_assets();
    if frontend.index.is_empty()
        || frontend.css.is_empty()
        || frontend.script.is_empty()
        || frontend.index.len() > MAX_FRONTEND_ASSET_BYTES
        || frontend.css.len() > MAX_FRONTEND_ASSET_BYTES
        || frontend.script.len() > MAX_FRONTEND_ASSET_BYTES
    {
        return Err(
            "the embedded frontend assets are invalid. Build the TypeScript frontend before compiling TraceFact UI."
                .to_string(),
        );
    }

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .map_err(|error| format!("could not bind the loopback listener: {error}"))?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("could not read the loopback listener address: {error}"))?;
    println!("TraceFact local UI: http://{address}");
    println!("API access is restricted to this loopback listener.");
    println!("Press Ctrl+C to stop TraceFact.");

    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                let response_and_head = match read_request(&mut stream) {
                    Ok(request) => {
                        let head_only = request.method == "HEAD";
                        (handle_request(request, address, &frontend), head_only)
                    }
                    Err(RequestError::TooLarge) => (
                        HttpResponse::error(
                            431,
                            "headers_too_large",
                            "The request headers exceed the supported size.",
                        ),
                        false,
                    ),
                    Err(RequestError::Malformed) => (
                        HttpResponse::error(
                            400,
                            "invalid_request",
                            "The HTTP request is malformed or unsupported.",
                        ),
                        false,
                    ),
                    Err(RequestError::Io(_)) => continue,
                };
                let _ = write_response(&mut stream, response_and_head.0, response_and_head.1);
            }
            Err(error) => eprintln!("TraceFact could not accept a local connection: {error}"),
        }
    }
    Ok(())
}

struct FrontendAssets {
    index: &'static [u8],
    css: &'static [u8],
    script: &'static [u8],
}

fn frontend_assets() -> FrontendAssets {
    FrontendAssets {
        index: FRONTEND_INDEX,
        css: FRONTEND_CSS,
        script: FRONTEND_SCRIPT,
    }
}

#[derive(Debug)]
enum RequestError {
    TooLarge,
    Malformed,
    Io(io::Error),
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max: usize,
) -> Result<Option<Vec<u8>>, RequestError> {
    let mut out = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(RequestError::Io)?;
        if available.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Err(RequestError::Malformed)
            };
        }
        let take = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        if out.len().saturating_add(take) > max {
            return Err(RequestError::TooLarge);
        }
        out.extend_from_slice(&available[..take]);
        reader.consume(take);
        if out.last() == Some(&b'\n') {
            return Ok(Some(out));
        }
    }
}

fn trim_line(mut line: Vec<u8>) -> Vec<u8> {
    while line
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        line.pop();
    }
    line
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, RequestError> {
    if !stream
        .peer_addr()
        .map_err(RequestError::Io)?
        .ip()
        .is_loopback()
    {
        return Err(RequestError::Malformed);
    }
    let mut reader = BufReader::new(stream);
    let request_line =
        read_bounded_line(&mut reader, MAX_REQUEST_LINE)?.ok_or(RequestError::Malformed)?;
    let request_line =
        String::from_utf8(trim_line(request_line)).map_err(|_| RequestError::Malformed)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(RequestError::Malformed)?.to_string();
    let target = parts.next().ok_or(RequestError::Malformed)?.to_string();
    let version = parts.next().ok_or(RequestError::Malformed)?;
    if parts.next().is_some() || !(version == "HTTP/1.0" || version == "HTTP/1.1") {
        return Err(RequestError::Malformed);
    }
    let mut headers = HashMap::new();
    let mut total = 0usize;
    let mut count = 0usize;
    loop {
        let line =
            read_bounded_line(&mut reader, MAX_HEADER_LINE)?.ok_or(RequestError::Malformed)?;
        total = total.saturating_add(line.len());
        count += 1;
        if total > MAX_HEADER_BYTES || count > MAX_HEADERS {
            return Err(RequestError::TooLarge);
        }
        let line = trim_line(line);
        if line.is_empty() {
            break;
        }
        let text = std::str::from_utf8(&line).map_err(|_| RequestError::Malformed)?;
        let (name, value) = text.split_once(':').ok_or(RequestError::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return Err(RequestError::Malformed);
        }
        let key = name.to_ascii_lowercase();
        if headers.contains_key(&key) {
            return Err(RequestError::Malformed);
        }
        let value = value.trim();
        if value
            .bytes()
            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
        {
            return Err(RequestError::Malformed);
        }
        headers.insert(key, value.to_string());
    }

    if headers.contains_key("transfer-encoding")
        || headers
            .get("content-length")
            .is_some_and(|value| value != "0")
    {
        return Err(RequestError::Malformed);
    }
    Ok(HttpRequest {
        method,
        target,
        headers,
    })
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn handle_request(
    request: HttpRequest,
    address: SocketAddr,
    frontend: &FrontendAssets,
) -> HttpResponse {
    if request.method != "GET" && request.method != "HEAD" {
        return HttpResponse::error(
            405,
            "method_not_allowed",
            "Only GET and HEAD requests are supported.",
        );
    }
    let expected_host = address.to_string();
    if request.headers.get("host").map(String::as_str) != Some(expected_host.as_str()) {
        return HttpResponse::error(
            400,
            "invalid_host",
            "The Host header does not match this local server.",
        );
    }
    let expected_origin = format!("http://{address}");
    if request
        .headers
        .get("origin")
        .is_some_and(|origin| origin != &expected_origin)
    {
        return HttpResponse::error(
            403,
            "origin_rejected",
            "Cross-origin requests are not permitted.",
        );
    }
    if request
        .headers
        .get("sec-fetch-site")
        .is_some_and(|site| site == "cross-site")
    {
        return HttpResponse::error(
            403,
            "origin_rejected",
            "Cross-origin requests are not permitted.",
        );
    }

    let (path, query) = match split_target(&request.target) {
        Ok(parts) => parts,
        Err(response) => return response,
    };
    let response = if path == "/api/health" {
        api_health()
    } else if path == "/api/runs" {
        api_runs(query)
    } else if let Some(id) = path.strip_prefix("/api/runs/") {
        handle_run_route(id, query)
    } else if path == "/api/baselines" {
        api_baselines(query)
    } else if let Some(name) = path.strip_prefix("/api/baselines/") {
        api_baseline(name, query)
    } else if path == "/api/comparisons" {
        api_comparison(query)
    } else if path == "/" || path == "/index.html" {
        read_static(frontend.index, "text/html; charset=utf-8")
    } else if path == "/app.css" {
        read_static(frontend.css, "text/css; charset=utf-8")
    } else if path == "/app.js" {
        read_static(frontend.script, "text/javascript; charset=utf-8")
    } else {
        HttpResponse::error(404, "not_found", "The requested resource was not found.")
    };
    response
}

fn split_target(target: &str) -> Result<(String, HashMap<String, String>), HttpResponse> {
    if target.len() > 4096
        || !target.starts_with('/')
        || target.starts_with("//")
        || target.contains('#')
        || target.contains('\\')
        || target.contains("://")
    {
        return Err(HttpResponse::error(
            400,
            "invalid_path",
            "The request target is invalid.",
        ));
    }
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    if raw_query.len() > MAX_QUERY_BYTES {
        return Err(HttpResponse::error(
            400,
            "invalid_query",
            "The query string exceeds the supported size.",
        ));
    }
    let path = if let Some(encoded_name) = raw_path.strip_prefix("/api/baselines/") {
        let name = percent_decode(encoded_name, false).map_err(|_| {
            HttpResponse::error(400, "invalid_path", "The request path is invalid.")
        })?;
        if name.contains('\\') {
            return Err(HttpResponse::error(
                400,
                "invalid_path",
                "The request path is invalid.",
            ));
        }
        format!("/api/baselines/{name}")
    } else {
        let mut decoded = Vec::new();
        for segment in raw_path.split('/') {
            let value = percent_decode(segment, false).map_err(|_| {
                HttpResponse::error(400, "invalid_path", "The request path is invalid.")
            })?;
            if value == "." || value == ".." || value.contains('/') || value.contains('\\') {
                return Err(HttpResponse::error(
                    400,
                    "invalid_path",
                    "The request path is invalid.",
                ));
            }
            decoded.push(value);
        }
        decoded.join("/")
    };
    let query = parse_query(raw_query)
        .map_err(|_| HttpResponse::error(400, "invalid_query", "The query string is invalid."))?;
    Ok((path, query))
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, ()> {
    let mut values = HashMap::new();
    if query.is_empty() {
        return Ok(values);
    }
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key, true)?;
        let value = percent_decode(value, true)?;
        if key.is_empty() || values.insert(key, value).is_some() {
            return Err(());
        }
    }
    Ok(values)
}

fn percent_decode(input: &str, plus_as_space: bool) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = hex_value(bytes[index + 1]).ok_or(())?;
                let lo = hex_value(bytes[index + 2]).ok_or(())?;
                decoded.push((hi << 4) | lo);
                index += 3;
            }
            b'+' if plus_as_space => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    let value = String::from_utf8(decoded).map_err(|_| ())?;
    if value.chars().any(char::is_control) {
        return Err(());
    }
    Ok(value)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn read_static(bytes: &'static [u8], content_type: &'static str) -> HttpResponse {
    if bytes.len() > MAX_FRONTEND_ASSET_BYTES {
        return HttpResponse::error(
            500,
            "asset_too_large",
            "A frontend asset exceeds the configured size limit.",
        );
    }
    HttpResponse::text(200, content_type, bytes.to_vec())
}

fn api_health() -> HttpResponse {
    match open_read_only() {
        Ok(connection) => {
            let version: i64 = connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .unwrap_or(0);
            HttpResponse::json(
                200,
                json!({"status":"ok","storage":"ready","schema_version":version,"api":"1.0"}),
            )
        }
        Err(_) => HttpResponse::json(
            503,
            json!({"status":"degraded","storage":"unavailable","api":"1.0"}),
        ),
    }
}

fn open_read_only() -> Result<Connection, String> {
    let path = storage::default_database_path()
        .map_err(|_| "default database location is unavailable".to_string())?;
    open_read_only_path(&path)
}

fn open_read_only_path(path: &Path) -> Result<Connection, String> {
    let parent = path
        .parent()
        .ok_or_else(|| "local database directory is unavailable".to_string())?;
    let parent_metadata = std::fs::symlink_metadata(parent)
        .map_err(|_| "local database directory is unavailable".to_string())?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err("local database directory is not a regular directory".to_string());
    }
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| "local database is unavailable".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("local database is not a regular file".to_string());
    }
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "local database could not be opened read-only".to_string())?;
    connection
        .busy_timeout(IO_TIMEOUT)
        .map_err(|_| "database busy timeout could not be configured".to_string())?;
    connection
        .execute_batch("PRAGMA query_only = ON; PRAGMA foreign_keys = ON;")
        .map_err(|_| "read-only database mode could not be enabled".to_string())?;
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| "database schema version could not be read".to_string())?;
    if version != 2 {
        return Err("database schema version is unsupported".to_string());
    }
    Ok(connection)
}

fn api_runs(query: HashMap<String, String>) -> HttpResponse {
    let params = match pagination(
        &query,
        DEFAULT_RUN_LIMIT,
        MAX_RUN_LIMIT,
        &["limit", "offset", "status"],
    ) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let status = query.get("status").map(String::as_str);
    if status
        .is_some_and(|value| !["running", "completed", "interrupted", "failed"].contains(&value))
    {
        return HttpResponse::error(400, "invalid_status", "The status filter is not supported.");
    }
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    let total: i64 = match connection.query_row(
        "SELECT COUNT(*) FROM runs WHERE (?1 IS NULL OR status = ?1)",
        params![status],
        |row| row.get(0),
    ) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let mut statement = match connection.prepare(
        "SELECT r.run_id, r.application, r.started_at_ms, r.ended_at_ms, r.status,
                COUNT(e.event_id) AS event_count
           FROM runs r LEFT JOIN events e ON e.run_id = r.run_id
          WHERE (?1 IS NULL OR r.status = ?1)
          GROUP BY r.run_id, r.application, r.started_at_ms, r.ended_at_ms, r.status
          ORDER BY r.started_at_ms DESC, r.run_id DESC LIMIT ?2 OFFSET ?3",
    ) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let rows = match statement.query_map(params![status, params.limit, params.offset], |row| {
        Ok(json!({"run_id":row.get::<_,String>(0)?,"application":row.get::<_,String>(1)?,"started_at_ms":row.get::<_,i64>(2)?,"ended_at_ms":row.get::<_,Option<i64>>(3)?,"status":row.get::<_,String>(4)?,"event_count":row.get::<_,i64>(5)?}))
    }) { Ok(value) => value, Err(_) => return internal_error() };
    let mut runs = Vec::new();
    for row in rows {
        match row {
            Ok(value) => runs.push(value),
            Err(_) => return internal_error(),
        }
    }
    let returned = runs.len();
    HttpResponse::json(
        200,
        json!({"runs":runs,"pagination":page_info(total, params.limit, params.offset, returned)}),
    )
}

fn handle_run_route(segment: &str, query: HashMap<String, String>) -> HttpResponse {
    let parts: Vec<&str> = segment.split('/').collect();
    if parts.is_empty() || parts.len() > 2 || !valid_identifier(parts[0]) {
        return HttpResponse::error(400, "invalid_run_id", "The run identifier is invalid.");
    }
    match parts.as_slice() {
        [id] if query.is_empty() => api_run(id),
        [id, "events"] => api_events(id, query),
        [id, "passport"] if query.is_empty() => api_passport(id),
        [id, "policy"] if query.is_empty() => api_policy(id),
        _ => HttpResponse::error(404, "not_found", "The requested resource was not found."),
    }
}

fn api_run(id: &str) -> HttpResponse {
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    let run = match connection.query_row(
        "SELECT run_id, application, started_at_ms, ended_at_ms, schema_version, status FROM runs WHERE run_id = ?1",
        params![id], |row| Ok((row.get::<_,String>(0)?, row.get::<_,String>(1)?, row.get::<_,i64>(2)?, row.get::<_,Option<i64>>(3)?, row.get::<_,String>(4)?, row.get::<_,String>(5)?))
    ).optional() { Ok(Some(value)) => value, Ok(None) => return not_found("run"), Err(_) => return internal_error() };
    let passport_json: String = match connection.query_row(
        "SELECT passport_json FROM passports WHERE run_id = ?1 ORDER BY generated_at_ms DESC LIMIT 1", params![id], |row| row.get(0)
    ) { Ok(value) => value, Err(_) => return internal_error() };
    let passport: Value = match serde_json::from_str(&passport_json) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let count: i64 = match connection.query_row(
        "SELECT COUNT(*) FROM events WHERE run_id = ?1",
        params![id],
        |row| row.get(0),
    ) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let evidence_summary = if count <= MAX_COMPARISON_EVENTS {
        match storage::get_run(&connection, id) {
            Ok(Some(stored)) => match analysis::evidence_bundle_from_run(&stored, now_ms()) {
                Ok(bundle) => {
                    json!({"status":"computed","scope":bundle.scope,"coverage":bundle.coverage})
                }
                Err(_) => {
                    json!({"status":"unavailable","reason":"Stored evidence could not be summarized; inspect the original events."})
                }
            },
            _ => return internal_error(),
        }
    } else {
        json!({"status":"not_computed","reason":"The run exceeds the API event limit. Use the CLI to inspect its full evidence coverage."})
    };
    let mut type_statement = match connection.prepare("SELECT event_type, COUNT(*) FROM events WHERE run_id = ?1 GROUP BY event_type ORDER BY event_type") { Ok(value) => value, Err(_) => return internal_error() };
    let type_rows = match type_statement.query_map(params![id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    }) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let mut event_types = Map::new();
    for row in type_rows {
        match row {
            Ok((name, count)) => {
                event_types.insert(name, json!(count));
            }
            Err(_) => return internal_error(),
        }
    }
    let mut source_statement = match connection.prepare(
        "SELECT source, COUNT(*) FROM events WHERE run_id = ?1 GROUP BY source ORDER BY source",
    ) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let source_rows = match source_statement.query_map(params![id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    }) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let mut sources = Vec::new();
    for row in source_rows {
        match row {
            Ok((source, count)) => sources.push(json!({"source":source,"event_count":count})),
            Err(_) => return internal_error(),
        }
    }
    HttpResponse::json(
        200,
        json!({"run":{"run_id":run.0,"application":run.1,"started_at_ms":run.2,"ended_at_ms":run.3,"schema_version":run.4,"status":run.5,"event_count":count},"passport":passport,"event_type_counts":event_types,"collector_sources":sources,"evidence_summary":evidence_summary,"coverage_note":"Coverage summaries describe recorded collection scope, collector provenance and known limitations. They do not prove that unobserved behaviour did not occur."}),
    )
}

fn api_events(id: &str, query: HashMap<String, String>) -> HttpResponse {
    let params = match pagination(
        &query,
        DEFAULT_EVENT_LIMIT,
        MAX_EVENT_LIMIT,
        &["limit", "offset", "type", "source"],
    ) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let event_type = query.get("type").map(String::as_str);
    let source = query.get("source").map(String::as_str);
    if event_type.is_some_and(|value| value.is_empty() || value.len() > 80)
        || source.is_some_and(|value| value.is_empty() || value.len() > 120)
    {
        return HttpResponse::error(400, "invalid_filter", "An event filter is invalid.");
    }
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    let exists: bool = match connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM runs WHERE run_id = ?1)",
        params![id],
        |row| row.get(0),
    ) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    if !exists {
        return not_found("run");
    }
    let total: i64 = match connection.query_row("SELECT COUNT(*) FROM events WHERE run_id = ?1 AND (?2 IS NULL OR event_type = ?2) AND (?3 IS NULL OR source = ?3)", params![id,event_type,source], |row| row.get(0)) { Ok(value) => value, Err(_) => return internal_error() };
    let mut statement = match connection.prepare(
        "SELECT event_id, timestamp_ms, event_type, pid, executable, subject, target, metadata_json, source, sensitivity
           FROM events WHERE run_id = ?1 AND (?2 IS NULL OR event_type = ?2) AND (?3 IS NULL OR source = ?3)
          ORDER BY timestamp_ms ASC, event_id ASC LIMIT ?4 OFFSET ?5"
    ) { Ok(value) => value, Err(_) => return internal_error() };
    let rows = match statement.query_map(params![id,event_type,source,params.limit,params.offset], |row| {
        let metadata_json: String = row.get(7)?;
        let (metadata, metadata_valid) = match serde_json::from_str::<Value>(&metadata_json) {
            Ok(value) => (value, true),
            Err(_) => (Value::Null, false),
        };
        Ok(json!({"event_id":row.get::<_,String>(0)?,"timestamp_ms":row.get::<_,i64>(1)?,"event_type":row.get::<_,String>(2)?,"pid":row.get::<_,Option<u32>>(3)?,"executable":row.get::<_,Option<String>>(4)?,"subject":row.get::<_,Option<String>>(5)?,"target":row.get::<_,Option<String>>(6)?,"metadata":metadata,"metadata_valid":metadata_valid,"source":row.get::<_,String>(8)?,"sensitivity":row.get::<_,String>(9)?}))
    }) { Ok(value) => value, Err(_) => return internal_error() };
    let mut events = Vec::new();
    for row in rows {
        match row {
            Ok(value) => events.push(value),
            Err(_) => return internal_error(),
        }
    }
    let returned = events.len();
    HttpResponse::json(
        200,
        json!({"run_id":id,"events":events,"pagination":page_info(total,params.limit,params.offset,returned),"filters":{"type":event_type,"source":source}}),
    )
}

fn api_passport(id: &str) -> HttpResponse {
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    let passport: Option<String> = match connection.query_row(
        "SELECT p.passport_json FROM passports p JOIN runs r ON r.run_id = p.run_id WHERE r.run_id = ?1 ORDER BY p.generated_at_ms DESC LIMIT 1",params![id],|row|row.get(0)
    ).optional() { Ok(value) => value, Err(_) => return internal_error() };
    match passport {
        Some(value) => match serde_json::from_str::<Value>(&value) {
            Ok(passport) => HttpResponse::json(200, json!({"passport":passport})),
            Err(_) => internal_error(),
        },
        None => not_found("run or passport"),
    }
}

fn api_policy(id: &str) -> HttpResponse {
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    let count = match event_count(&connection, id) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    if count > MAX_COMPARISON_EVENTS {
        return HttpResponse::error(
            413,
            "policy_run_too_large",
            "The run exceeds the API event limit. Use the CLI for policy analysis.",
        );
    }
    let run = match storage::get_run(&connection, id) {
        Ok(Some(value)) => value,
        Ok(None) => return not_found("run"),
        Err(_) => return internal_error(),
    };
    match policy::check_run(&run, now_ms()) {
        Ok(report) => match serde_json::to_value(report) {
            Ok(value) => HttpResponse::json(200, json!({"policy":value})),
            Err(_) => internal_error(),
        },
        Err(_) => HttpResponse::error(
            422,
            "policy_unavailable",
            "The policy report could not be generated for this run.",
        ),
    }
}

fn api_baselines(query: HashMap<String, String>) -> HttpResponse {
    let page = match pagination(
        &query,
        DEFAULT_BASELINE_LIMIT,
        MAX_BASELINE_LIMIT,
        &["limit", "offset"],
    ) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    let total: i64 =
        match connection.query_row("SELECT COUNT(*) FROM baselines", [], |row| row.get(0)) {
            Ok(value) => value,
            Err(_) => return internal_error(),
        };
    let mut statement = match connection.prepare(
        "SELECT name, application, created_at_ms, source_run_id, coverage_json FROM baselines ORDER BY created_at_ms DESC, name COLLATE NOCASE ASC LIMIT ?1 OFFSET ?2"
    ) { Ok(value) => value, Err(_) => return internal_error() };
    let rows = match statement.query_map(params![page.limit,page.offset], |row| {
        let coverage_json: String = row.get(4)?;
        let (coverage, coverage_valid) = match serde_json::from_str::<Value>(&coverage_json) {
            Ok(value) => (value, true),
            Err(_) => (Value::Null, false),
        };
        Ok(json!({"name":row.get::<_,String>(0)?,"application":row.get::<_,String>(1)?,"created_at_ms":row.get::<_,i64>(2)?,"source_run_id":row.get::<_,String>(3)?,"event_count":coverage.get("event_count").cloned().unwrap_or(Value::Null),"collector_sources":coverage.get("collector_sources").cloned().unwrap_or(json!([])),"coverage_valid":coverage_valid}))
    }) { Ok(value) => value, Err(_) => return internal_error() };
    let mut baselines = Vec::new();
    for row in rows {
        match row {
            Ok(value) => baselines.push(value),
            Err(_) => return internal_error(),
        }
    }
    let returned = baselines.len();
    HttpResponse::json(
        200,
        json!({"baselines":baselines,"pagination":page_info(total,page.limit,page.offset,returned)}),
    )
}

fn api_baseline(encoded_name: &str, query: HashMap<String, String>) -> HttpResponse {
    if !query.is_empty() {
        return HttpResponse::error(
            400,
            "unexpected_query",
            "This endpoint does not accept query parameters.",
        );
    }
    let name = encoded_name.to_string();
    if storage::validate_baseline_name(&name).is_err() {
        return HttpResponse::error(
            400,
            "invalid_baseline_name",
            "The baseline name is invalid.",
        );
    }
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    match storage::get_baseline(&connection, &name) {
        Ok(Some(value)) => match serde_json::to_value(value) {
            Ok(value) => HttpResponse::json(200, json!({"baseline":value})),
            Err(_) => internal_error(),
        },
        Ok(None) => not_found("baseline"),
        Err(_) => internal_error(),
    }
}

fn api_comparison(query: HashMap<String, String>) -> HttpResponse {
    if query.len() != 2 || !query.contains_key("baseline") || !query.contains_key("run_id") {
        return HttpResponse::error(
            400,
            "invalid_parameters",
            "Provide exactly baseline and run_id query parameters.",
        );
    }
    let name = &query["baseline"];
    let run_id = &query["run_id"];
    if storage::validate_baseline_name(name).is_err() || !valid_identifier(run_id) {
        return HttpResponse::error(
            400,
            "invalid_parameters",
            "The baseline name or run identifier is invalid.",
        );
    }
    let connection = match open_read_only() {
        Ok(value) => value,
        Err(_) => return storage_unavailable(),
    };
    let baseline = match storage::get_baseline(&connection, name) {
        Ok(Some(value)) => value,
        Ok(None) => return not_found("baseline"),
        Err(_) => return internal_error(),
    };
    let baseline_count = match event_count(&connection, &baseline.source_run_id) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    let current_count = match event_count(&connection, run_id) {
        Ok(value) => value,
        Err(_) => return internal_error(),
    };
    if baseline_count > MAX_COMPARISON_EVENTS || current_count > MAX_COMPARISON_EVENTS {
        return HttpResponse::error(
            413,
            "comparison_too_large",
            "A comparison run exceeds the API event limit. Use the CLI for this comparison.",
        );
    }
    let baseline_run = match storage::get_run(&connection, &baseline.source_run_id) {
        Ok(Some(value)) => value,
        Ok(None) => return not_found("baseline source run"),
        Err(_) => return internal_error(),
    };
    let current_run = match storage::get_run(&connection, run_id) {
        Ok(Some(value)) => value,
        Ok(None) => return not_found("current run"),
        Err(_) => return internal_error(),
    };
    match analysis::compare_baseline_to_run(&baseline, &baseline_run, &current_run, now_ms()) {
        Ok(report) => match serde_json::to_value(report) {
            Ok(value) => HttpResponse::json(200, json!({"comparison":value})),
            Err(_) => internal_error(),
        },
        Err(_) => HttpResponse::error(
            422,
            "comparison_unavailable",
            "The existing comparison engine rejected these runs or their evidence was incomplete.",
        ),
    }
}

fn event_count(connection: &Connection, run_id: &str) -> Result<i64, rusqlite::Error> {
    connection.query_row(
        "SELECT COUNT(*) FROM events WHERE run_id = ?1",
        params![run_id],
        |row| row.get(0),
    )
}

#[derive(Clone, Copy)]
struct PageParams {
    limit: u32,
    offset: u32,
}

fn pagination(
    query: &HashMap<String, String>,
    default_limit: u32,
    max_limit: u32,
    allowed: &[&str],
) -> Result<PageParams, HttpResponse> {
    if query.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(HttpResponse::error(
            400,
            "unexpected_query",
            "One or more query parameters are not supported.",
        ));
    }
    let limit = parse_u32(query.get("limit"), default_limit, max_limit, "limit")?;
    let offset = parse_u32(query.get("offset"), 0, u32::MAX, "offset")?;
    Ok(PageParams { limit, offset })
}

fn parse_u32(
    value: Option<&String>,
    default: u32,
    max: u32,
    field: &'static str,
) -> Result<u32, HttpResponse> {
    let Some(value) = value else {
        return Ok(default);
    };
    let parsed = value.parse::<u32>().map_err(|_| {
        HttpResponse::error(400, "invalid_pagination", "A pagination value is invalid.")
    })?;
    if parsed == 0 && field == "limit" || parsed > max {
        return Err(HttpResponse::error(
            400,
            "invalid_pagination",
            "A pagination value is outside the supported range.",
        ));
    }
    Ok(parsed)
}

fn page_info(total: i64, limit: u32, offset: u32, returned: usize) -> Value {
    json!({"total":total.max(0),"limit":limit,"offset":offset,"returned":returned,"has_more":i64::from(offset).saturating_add(returned as i64) < total})
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

fn storage_unavailable() -> HttpResponse {
    HttpResponse::error(
        503,
        "storage_unavailable",
        "TraceFact's local database is unavailable or has an unsupported schema.",
    )
}

fn internal_error() -> HttpResponse {
    HttpResponse::error(500, "internal_error", "The request could not be completed.")
}

fn not_found(kind: &'static str) -> HttpResponse {
    let message = match kind {
        "run" => "The requested run was not found.",
        "baseline" => "The requested baseline was not found.",
        "baseline source run" => "The baseline's source run was not found.",
        "current run" => "The comparison run was not found.",
        "comparison run" => "One or both comparison runs were not found.",
        "run or passport" => "The requested run or its Runtime Passport was not found.",
        _ => "The requested resource was not found.",
    };
    HttpResponse::error(404, "not_found", message)
}

fn write_response(
    stream: &mut TcpStream,
    response: HttpResponse,
    head_only: bool,
) -> io::Result<()> {
    let status_text = match response.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        422 => "Unprocessable Content",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    write!(stream,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: {}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nAllow: GET, HEAD\r\nCross-Origin-Resource-Policy: same-origin\r\nCross-Origin-Opener-Policy: same-origin\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\nContent-Security-Policy: {}\r\n\r\n",
        response.status,status_text,response.content_type,response.body.len(),response.cache_control,CSP
    )?;
    if !head_only {
        stream.write_all(&response.body)?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_reject_slashes_and_control_characters() {
        assert!(valid_identifier("snap-123-42"));
        assert!(!valid_identifier("../secret"));
        assert!(!valid_identifier(""));
        assert!(!valid_identifier("a/b"));
    }

    #[test]
    fn percent_decoding_rejects_encoded_path_separators_at_path_level() {
        let (path, _) = split_target("/api/runs/snap-1").unwrap();
        assert_eq!(path, "/api/runs/snap-1");
        assert!(split_target("/api/runs/%2fetc").is_err());
        assert!(split_target("/api/runs/%2e%2e").is_err());
        assert_eq!(
            split_target("/api/baselines/base%2Fname").unwrap().0,
            "/api/baselines/base/name"
        );
    }

    #[test]
    fn query_parser_rejects_duplicate_keys_and_bad_escapes() {
        assert!(parse_query("limit=5&limit=6").is_err());
        assert!(parse_query("limit=%GG").is_err());
        assert_eq!(
            parse_query("type=process_start")
                .unwrap()
                .get("type")
                .unwrap(),
            "process_start"
        );
    }

    #[test]
    fn pagination_enforces_limits_and_rejects_unknown_keys() {
        let query = HashMap::from([("limit".to_string(), "201".to_string())]);
        assert!(pagination(&query, 50, 200, &["limit", "offset"]).is_err());
        let query = HashMap::from([("drop".to_string(), "table".to_string())]);
        assert!(pagination(&query, 50, 200, &["limit", "offset"]).is_err());
    }

    #[test]
    fn read_only_database_opens_without_migration_side_effects() {
        let path =
            std::env::temp_dir().join(format!("tracefact-api-read-only-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let writable = Connection::open(&path).unwrap();
        writable
            .execute_batch("CREATE TABLE probe(value INTEGER); PRAGMA user_version=2;")
            .unwrap();
        drop(writable);

        let readonly = open_read_only_path(&path).expect("database should open read-only");
        assert!(readonly
            .execute("INSERT INTO probe VALUES (1)", [])
            .is_err());
        drop(readonly);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn request_gate_rejects_mutations_and_foreign_origins() {
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43123);
        let frontend = frontend_assets();
        let mutation = HttpRequest {
            method: "POST".into(),
            target: "/api/health".into(),
            headers: HashMap::from([("host".into(), address.to_string())]),
        };
        assert_eq!(handle_request(mutation, address, &frontend).status, 405);
        let cross_origin = HttpRequest {
            method: "GET".into(),
            target: "/api/health".into(),
            headers: HashMap::from([
                ("host".into(), address.to_string()),
                ("origin".into(), "https://attacker.example".into()),
            ]),
        };
        assert_eq!(handle_request(cross_origin, address, &frontend).status, 403);
        let wrong_host = HttpRequest {
            method: "GET".into(),
            target: "/api/health".into(),
            headers: HashMap::from([("host".into(), "localhost:43123".into())]),
        };
        assert_eq!(handle_request(wrong_host, address, &frontend).status, 400);
    }

    #[test]
    fn embedded_frontend_assets_are_available_for_standalone_ui() {
        let frontend = frontend_assets();

        assert!(!frontend.index.is_empty());
        assert!(!frontend.css.is_empty());
        assert!(!frontend.script.is_empty());
        assert!(frontend.index.len() <= MAX_FRONTEND_ASSET_BYTES);
        assert!(frontend.css.len() <= MAX_FRONTEND_ASSET_BYTES);
        assert!(frontend.script.len() <= MAX_FRONTEND_ASSET_BYTES);

        let html = std::str::from_utf8(frontend.index).expect("frontend HTML should be UTF-8");
        assert!(html.contains("/app.css"));
        assert!(html.contains("/app.js"));
    }

    #[test]
    fn static_asset_response_uses_embedded_bytes() {
        let response = read_static(b"tracefact-asset", "text/plain; charset=utf-8");

        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
        assert_eq!(response.body, b"tracefact-asset");
    }
}
