//! Sentinel — LLM firewall.
//!
//! Inspects agent LLM API requests/responses and enforces:
//! - Prompt injection detection (pattern-based)
//! - Tool risk level enforcement (from agent manifests)
//! - Per-agent API rate limiting (sliding window)
//! - Sensitive data detection in responses (credit cards, SSNs, API keys)
//!
//! Designed as a standalone library and daemon. Can be embedded in any
//! agent runtime, not just NullBox.

pub mod inspect;
pub mod patterns;
pub mod rate;
pub mod sensitive;
