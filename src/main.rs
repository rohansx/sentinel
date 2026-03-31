//! Sentinel daemon — LLM firewall.
//!
//! Listens on a Unix socket for inspect/register/deregister commands.
//! Designed to be managed by nulld on NullBox, or run standalone anywhere.
//!
//! Protocol: newline-delimited JSON on Unix socket.
//!
//! Usage:
//!   sentinel                              # default: /run/sentinel.sock
//!   sentinel --socket /tmp/sentinel.sock  # custom path

use sentinel::inspect::{AgentPolicy, Inspector, RiskLevel};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;

const DEFAULT_SOCKET: &str = "/run/sentinel.sock";
const MAX_REQUEST_BYTES: u64 = 65536;

fn main() {
    let socket_path = parse_args();

    let result = run_daemon(&socket_path);
    if let Err(e) = result {
        log(&format!("sentinel: fatal: {e}"));
        std::process::exit(1);
    }
}

fn parse_args() -> String {
    let args: Vec<String> = std::env::args().collect();
    let mut socket = DEFAULT_SOCKET.to_string();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--socket" && i + 1 < args.len() {
            socket = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    socket
}

fn run_daemon(socket_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    log("sentinel: starting LLM firewall");

    let mut inspector = Inspector::new();

    let sock = Path::new(socket_path);
    if sock.exists() {
        std::fs::remove_file(sock)?;
    }

    let listener = UnixListener::bind(socket_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    }

    log(&format!("sentinel: listening on {socket_path}"));

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => handle_connection(&stream, &mut inspector),
            Err(e) => log(&format!("sentinel: accept error: {e}")),
        }
    }

    Ok(())
}

fn handle_connection(
    stream: &std::os::unix::net::UnixStream,
    inspector: &mut Inspector,
) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));

    let reader = BufReader::new(stream.take(MAX_REQUEST_BYTES));
    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => return,
        };

        let request: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => return,
        };

        let method = request
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("");

        let response = match method {
            "inspect" => handle_inspect(&request, inspector),
            "inspect-response" => handle_inspect_response(&request, inspector),
            "check-rate" => handle_check_rate(&request, inspector),
            "register" => handle_register(&request, inspector),
            "deregister" => handle_deregister(&request, inspector),
            "stats" => handle_stats(),
            _ => serde_json::json!({"error": format!("unknown method: {method}")}),
        };

        let mut writer = stream;
        let _ = writeln!(writer, "{}", serde_json::to_string(&response).unwrap_or_default());
        let _ = writer.flush();
    }
}

fn handle_register(
    request: &serde_json::Value,
    inspector: &mut Inspector,
) -> serde_json::Value {
    let agent = match request.get("agent").and_then(|a| a.as_str()) {
        Some(a) if !a.is_empty() => a,
        _ => return serde_json::json!({"error": "missing 'agent' field"}),
    };

    let max_api = request
        .get("max_api_calls_per_hour")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let max_risk = request
        .get("max_tool_risk")
        .and_then(|v| v.as_str())
        .map(RiskLevel::from_str_loose)
        .unwrap_or(RiskLevel::Medium);

    let tools: HashMap<String, RiskLevel> = request
        .get("tools")
        .and_then(|t| t.as_object())
        .map(|obj| {
            obj.iter()
                .map(|(k, v)| {
                    let risk = v.as_str().map(RiskLevel::from_str_loose).unwrap_or(RiskLevel::Critical);
                    (k.clone(), risk)
                })
                .collect()
        })
        .unwrap_or_default();

    inspector.register(AgentPolicy {
        name: agent.to_string(),
        max_api_calls_per_hour: max_api,
        tools,
        max_tool_risk: max_risk,
    });

    log(&format!("sentinel: registered '{agent}' (rate={max_api}/hr, max_risk={max_risk})"));
    serde_json::json!({"ok": true})
}

fn handle_deregister(
    request: &serde_json::Value,
    inspector: &mut Inspector,
) -> serde_json::Value {
    let agent = match request.get("agent").and_then(|a| a.as_str()) {
        Some(a) => a,
        None => return serde_json::json!({"error": "missing 'agent' field"}),
    };

    inspector.deregister(agent);
    log(&format!("sentinel: deregistered '{agent}'"));
    serde_json::json!({"ok": true})
}

fn handle_inspect(
    request: &serde_json::Value,
    inspector: &mut Inspector,
) -> serde_json::Value {
    let agent = request
        .get("agent")
        .and_then(|a| a.as_str())
        .unwrap_or("unknown");

    let messages: Vec<serde_json::Value> = request
        .get("messages")
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default();

    let tools_called: Vec<String> = request
        .get("tools_called")
        .and_then(|t| t.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let result = inspector.inspect_request(agent, &messages, &tools_called);

    if !result.allowed {
        log(&format!(
            "sentinel: BLOCKED '{}': {}",
            agent,
            result.reason.as_deref().unwrap_or("unknown")
        ));
    }

    serde_json::to_value(&result).unwrap_or(serde_json::json!({"error": "serialize failed"}))
}

fn handle_inspect_response(
    request: &serde_json::Value,
    inspector: &Inspector,
) -> serde_json::Value {
    let agent = request
        .get("agent")
        .and_then(|a| a.as_str())
        .unwrap_or("unknown");

    let content = request
        .get("content")
        .and_then(|c| c.as_str())
        .unwrap_or("");

    let result = inspector.inspect_response(agent, content);

    if !result.allowed {
        log(&format!(
            "sentinel: BLOCKED response for '{}': {}",
            agent,
            result.reason.as_deref().unwrap_or("unknown")
        ));
    }

    serde_json::to_value(&result).unwrap_or(serde_json::json!({"error": "serialize failed"}))
}

fn handle_check_rate(
    request: &serde_json::Value,
    inspector: &Inspector,
) -> serde_json::Value {
    let agent = request
        .get("agent")
        .and_then(|a| a.as_str())
        .unwrap_or("unknown");

    let rate = inspector.check_rate(agent);
    serde_json::json!({
        "ok": rate.allowed,
        "remaining": rate.remaining,
        "limit": rate.limit,
    })
}

fn handle_stats() -> serde_json::Value {
    serde_json::json!({"ok": true, "version": env!("CARGO_PKG_VERSION")})
}

fn log(msg: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/kmsg")
    {
        let _ = writeln!(f, "{msg}");
    } else {
        eprintln!("{msg}");
    }
}
