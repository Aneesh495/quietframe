use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Online streaming mean and sample variance using Welford's algorithm.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WelfordTracker {
    pub count: u64,
    pub mean: f64,
    m2: f64,
    pub min: f64,
    pub max: f64,
}

impl WelfordTracker {
    pub fn new() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
        }
    }

    pub fn record(&mut self, value: f64) {
        self.count += 1;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
        let delta = value - self.mean;
        self.mean += delta / (self.count as f64);
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }

    pub fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.m2 / ((self.count - 1) as f64)
        }
    }

    pub fn stddev(&self) -> f64 {
        self.variance().sqrt()
    }
}

/// Fixed-bucket log-linear latency histogram in microseconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyHistogram {
    pub bounds_us: Vec<u64>,
    pub counts: Vec<u64>,
    pub total_count: u64,
    pub sum_us: u128,
    pub tracker: WelfordTracker,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        let bounds_us = vec![
            1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000,
            100_000, 250_000, 1_000_000,
        ];
        let counts = vec![0; bounds_us.len() + 1];
        Self {
            bounds_us,
            counts,
            total_count: 0,
            sum_us: 0,
            tracker: WelfordTracker::new(),
        }
    }

    pub fn observe_us(&mut self, us: u64) {
        self.total_count += 1;
        self.sum_us += us as u128;
        self.tracker.record(us as f64);
        for (i, &bound) in self.bounds_us.iter().enumerate() {
            if us <= bound {
                self.counts[i] += 1;
                return;
            }
        }
        if let Some(last) = self.counts.last_mut() {
            *last += 1;
        }
    }

    /// Computes approximate quantile upper-bound in microseconds (q in [0.0, 1.0]).
    pub fn quantile_us(&self, q: f64) -> u64 {
        if self.total_count == 0 {
            return 0;
        }
        let target = ((self.total_count as f64) * q.clamp(0.0, 1.0)).ceil() as u64;
        let mut cumulative = 0u64;
        for (i, &c) in self.counts.iter().enumerate() {
            cumulative += c;
            if cumulative >= target.max(1) {
                return if i < self.bounds_us.len() {
                    self.bounds_us[i]
                } else {
                    self.tracker.max as u64
                };
            }
        }
        self.tracker.max as u64
    }
}

/// Prometheus / OpenMetrics text exporter for compiler, DNS, and lab counters.
#[derive(Debug, Clone, Default)]
pub struct OpenMetricsRegistry {
    counters: BTreeMap<String, (String, u64)>,
    gauges: BTreeMap<String, (String, f64)>,
    histograms: BTreeMap<String, (String, LatencyHistogram)>,
}

impl OpenMetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_counter(&mut self, name: &str, help: &str, value: u64) {
        self.counters
            .insert(name.to_string(), (help.to_string(), value));
    }

    pub fn set_gauge(&mut self, name: &str, help: &str, value: f64) {
        self.gauges
            .insert(name.to_string(), (help.to_string(), value));
    }

    pub fn set_histogram(&mut self, name: &str, help: &str, hist: LatencyHistogram) {
        self.histograms
            .insert(name.to_string(), (help.to_string(), hist));
    }

    pub fn render_openmetrics(&self) -> String {
        let mut out = String::new();
        for (name, (help, val)) in &self.counters {
            out.push_str(&format!("# HELP {name} {help}\n"));
            out.push_str(&format!("# TYPE {name} counter\n"));
            out.push_str(&format!("{name}_total {val}\n"));
        }
        for (name, (help, val)) in &self.gauges {
            out.push_str(&format!("# HELP {name} {help}\n"));
            out.push_str(&format!("# TYPE {name} gauge\n"));
            out.push_str(&format!("{name} {val:.4}\n"));
        }
        for (name, (help, hist)) in &self.histograms {
            out.push_str(&format!("# HELP {name} {help}\n"));
            out.push_str(&format!("# TYPE {name} histogram\n"));
            let mut cum = 0u64;
            for (i, &b) in hist.bounds_us.iter().enumerate() {
                cum += hist.counts[i];
                out.push_str(&format!("{name}_bucket{{le=\"{b}\"}} {cum}\n"));
            }
            cum += hist.counts.last().copied().unwrap_or(0);
            out.push_str(&format!("{name}_bucket{{le=\"+Inf\"}} {cum}\n"));
            out.push_str(&format!("{name}_sum {}\n", hist.sum_us));
            out.push_str(&format!("{name}_count {}\n", hist.total_count));
        }
        out.push_str("# EOF\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welford_histogram_and_openmetrics_render() {
        let mut hist = LatencyHistogram::new();
        for v in [12, 18, 22, 45, 90, 120, 480] {
            hist.observe_us(v);
        }
        assert!(hist.quantile_us(0.5) >= 25);
        assert!(hist.quantile_us(0.95) >= 480);
        assert!(hist.tracker.stddev() > 0.0);

        let mut reg = OpenMetricsRegistry::new();
        reg.set_counter("qf_network_blocked", "Blocked network requests", 42);
        reg.set_gauge("qf_reload_availability", "Service availability pct", 100.0);
        reg.set_histogram("qf_eval_latency_us", "Evaluation latency in microseconds", hist);
        let text = reg.render_openmetrics();
        assert!(text.contains("qf_network_blocked_total 42"));
        assert!(text.contains("# EOF"));
    }
}
