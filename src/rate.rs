//! Per-agent API rate limiter.
//!
//! Sliding window counter: tracks API calls per agent within a 1-hour window.
//! Each agent has a configurable `max_api_calls_per_hour` from its manifest.

use std::collections::HashMap;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(3600); // 1 hour

/// Per-agent rate limit state.
struct AgentRate {
    max_calls: u32,
    timestamps: Vec<Instant>,
}

/// Rate limiter for all agents.
pub struct RateLimiter {
    agents: HashMap<String, AgentRate>,
}

/// Result of a rate check.
#[derive(Debug, Clone)]
pub struct RateResult {
    pub allowed: bool,
    pub remaining: u32,
    pub limit: u32,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            agents: HashMap::new(),
        }
    }

    /// Register an agent with its rate limit. Replaces any existing registration.
    pub fn register(&mut self, agent: &str, max_calls: u32) {
        self.agents.insert(
            agent.to_string(),
            AgentRate {
                max_calls,
                timestamps: Vec::new(),
            },
        );
    }

    /// Deregister an agent, removing its rate state.
    pub fn deregister(&mut self, agent: &str) {
        self.agents.remove(agent);
    }

    /// Check if an agent can make an API call. If allowed, records the call.
    pub fn check_and_record(&mut self, agent: &str) -> RateResult {
        let Some(state) = self.agents.get_mut(agent) else {
            // Unknown agent — allow (no limit registered)
            return RateResult {
                allowed: true,
                remaining: u32::MAX,
                limit: 0,
            };
        };

        // 0 means unlimited
        if state.max_calls == 0 {
            return RateResult {
                allowed: true,
                remaining: u32::MAX,
                limit: 0,
            };
        }

        let now = Instant::now();
        let cutoff = now - WINDOW;

        // Prune old timestamps outside the window
        state.timestamps.retain(|t| *t > cutoff);

        let used = state.timestamps.len() as u32;
        if used >= state.max_calls {
            return RateResult {
                allowed: false,
                remaining: 0,
                limit: state.max_calls,
            };
        }

        // Record this call
        state.timestamps.push(now);
        RateResult {
            allowed: true,
            remaining: state.max_calls - used - 1,
            limit: state.max_calls,
        }
    }

    /// Check remaining calls without recording.
    pub fn remaining(&self, agent: &str) -> RateResult {
        let Some(state) = self.agents.get(agent) else {
            return RateResult {
                allowed: true,
                remaining: u32::MAX,
                limit: 0,
            };
        };

        if state.max_calls == 0 {
            return RateResult {
                allowed: true,
                remaining: u32::MAX,
                limit: 0,
            };
        }

        let cutoff = Instant::now() - WINDOW;
        let used = state.timestamps.iter().filter(|t| **t > cutoff).count() as u32;
        let remaining = state.max_calls.saturating_sub(used);

        RateResult {
            allowed: remaining > 0,
            remaining,
            limit: state.max_calls,
        }
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_agent() {
        let mut rl = RateLimiter::new();
        rl.register("agent", 0);
        let r = rl.check_and_record("agent");
        assert!(r.allowed);
        assert_eq!(r.remaining, u32::MAX);
    }

    #[test]
    fn unknown_agent_allowed() {
        let mut rl = RateLimiter::new();
        let r = rl.check_and_record("unknown");
        assert!(r.allowed);
    }

    #[test]
    fn rate_limit_enforced() {
        let mut rl = RateLimiter::new();
        rl.register("agent", 3);

        assert!(rl.check_and_record("agent").allowed); // 1
        assert!(rl.check_and_record("agent").allowed); // 2
        assert!(rl.check_and_record("agent").allowed); // 3
        let r = rl.check_and_record("agent");           // 4 — blocked
        assert!(!r.allowed);
        assert_eq!(r.remaining, 0);
    }

    #[test]
    fn remaining_without_recording() {
        let mut rl = RateLimiter::new();
        rl.register("agent", 10);
        rl.check_and_record("agent");
        rl.check_and_record("agent");

        let r = rl.remaining("agent");
        assert!(r.allowed);
        assert_eq!(r.remaining, 8);
    }

    #[test]
    fn deregister_clears_state() {
        let mut rl = RateLimiter::new();
        rl.register("agent", 1);
        rl.check_and_record("agent");
        rl.deregister("agent");

        // After deregister, agent is unknown — allowed
        let r = rl.check_and_record("agent");
        assert!(r.allowed);
    }

    #[test]
    fn separate_agents_independent() {
        let mut rl = RateLimiter::new();
        rl.register("a", 2);
        rl.register("b", 2);

        rl.check_and_record("a");
        rl.check_and_record("a");
        assert!(!rl.check_and_record("a").allowed); // a exhausted

        assert!(rl.check_and_record("b").allowed); // b still has quota
    }
}
