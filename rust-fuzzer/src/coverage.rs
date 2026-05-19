use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CoveragePoint {
    pub hit_count: u64,
    pub first_seen: Instant,
    pub last_seen: Instant,
    pub payload_size: usize,
}

#[derive(Debug, Clone)]
pub struct CoverageStats {
    pub total_points: usize,
    pub new_points: u64,
    pub coverage_growth: Vec<(Duration, usize)>,
    pub start_time: Instant,
}

impl CoverageStats {
    pub fn new() -> Self {
        CoverageStats {
            total_points: 0,
            new_points: 0,
            coverage_growth: Vec::new(),
            start_time: Instant::now(),
        }
    }

    pub fn record_point(&mut self) {
        self.new_points += 1;
        self.total_points += 1;
        let elapsed = self.start_time.elapsed();
        self.coverage_growth.push((elapsed, self.total_points));
    }

    pub fn get_coverage_data(&self) -> Vec<(f64, usize)> {
        self.coverage_growth
            .iter()
            .map(|(d, c)| (d.as_secs_f64(), *c))
            .collect()
    }

    pub fn get_coverage_rate(&self, window: Duration) -> f64 {
        let cutoff = self.start_time.elapsed().saturating_sub(window);
        let recent_count = self
            .coverage_growth
            .iter()
            .rev()
            .take_while(|(d, _)| d.as_secs_f64() > cutoff.as_secs_f64())
            .count();
        recent_count as f64 / window.as_secs_f64()
    }
}

impl Default for CoverageStats {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResponseType {
    Success,
    ErrorSql,
    ErrorAuth,
    ErrorConnection,
    ErrorTimeout,
    Crash,
    Hang,
    UnexpectedResponse,
    ParseError,
    AccessDenied,
}

#[derive(Debug, Clone)]
pub struct ResponseInfo {
    pub response_type: ResponseType,
    pub error_code: Option<u16>,
    pub error_message: Option<String>,
    pub response_time: Duration,
    pub response_size: usize,
}

pub struct AdaptiveStrategy {
    response_history: Vec<(ResponseInfo, Vec<u8>)>,
    strategy_weights: HashMap<String, f64>,
    success_patterns: HashSet<String>,
    error_patterns: HashMap<String, usize>,
    last_coverage_rate: f64,
    adaptation_count: u64,
}

impl AdaptiveStrategy {
    pub fn new() -> Self {
        let mut strategy_weights = HashMap::new();
        strategy_weights.insert("deterministic".to_string(), 0.3);
        strategy_weights.insert("random".to_string(), 0.5);
        strategy_weights.insert("splicing".to_string(), 0.2);

        AdaptiveStrategy {
            response_history: Vec::new(),
            strategy_weights,
            success_patterns: HashSet::new(),
            error_patterns: HashMap::new(),
            last_coverage_rate: 0.0,
            adaptation_count: 0,
        }
    }

    pub fn record_response(&mut self, response: ResponseInfo, payload: &[u8]) {
        self.response_history.push((response.clone(), payload.to_vec()));

        if self.response_history.len() > 1000 {
            self.response_history.remove(0);
        }

        if let Some(msg) = &response.error_message {
            *self.error_patterns.entry(msg.clone()).or_insert(0) += 1;
        }

        if self.is_interesting_response(&response) {
            let pattern = Self::extract_pattern(payload);
            self.success_patterns.insert(pattern);
        }
    }

    pub fn is_interesting_response(&self, response: &ResponseInfo) -> bool {
        matches!(
            response.response_type,
            ResponseType::Crash
                | ResponseType::Hang
                | ResponseType::UnexpectedResponse
                | ResponseType::ParseError
                | ResponseType::ErrorSql
        )
    }

    fn extract_pattern(data: &[u8]) -> String {
        if data.len() < 8 {
            return hex::encode(data);
        }
        let sample = if data.len() <= 64 {
            data
        } else {
            &data[0..64]
        };
        hex::encode(sample)
    }

    pub fn adapt_strategy(&mut self, coverage_rate: f64) {
        self.adaptation_count += 1;
        
        let coverage_trend = if coverage_rate > self.last_coverage_rate * 1.5 {
            "increasing"
        } else if coverage_rate < self.last_coverage_rate * 0.5 {
            "decreasing"
        } else {
            "stable"
        };

        match coverage_trend {
            "decreasing" => {
                *self.strategy_weights.get_mut("random").unwrap() *= 1.2;
                *self.strategy_weights.get_mut("splicing").unwrap() *= 1.5;
            }
            "increasing" => {
                *self.strategy_weights.get_mut("deterministic").unwrap() *= 1.3;
            }
            _ => {}
        }

        self.normalize_weights();
        self.last_coverage_rate = coverage_rate;
    }

    fn normalize_weights(&mut self) {
        let total: f64 = self.strategy_weights.values().sum();
        if total > 0.0 {
            for weight in self.strategy_weights.values_mut() {
                *weight /= total;
            }
        }
    }

    pub fn get_next_strategy(&self) -> &str {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let roll: f64 = rng.gen();
        let mut cumulative = 0.0;

        for (strategy, &weight) in &self.strategy_weights {
            cumulative += weight;
            if roll <= cumulative {
                return strategy;
            }
        }

        "random"
    }

    pub fn get_suggested_payloads(&self, count: usize) -> Vec<Vec<u8>> {
        let mut rng = rand::thread_rng();
        let interesting: Vec<_> = self
            .response_history
            .iter()
            .filter(|(r, _)| self.is_interesting_response(r))
            .map(|(_, p)| p)
            .collect();

        let mut result = Vec::new();
        for _ in 0..count.min(interesting.len()) {
            if let Some(&payload) = interesting.choose(&mut rng) {
                result.push(payload.clone());
            }
        }
        result
    }

    pub fn get_stats(&self) -> AdaptiveStats {
        let error_types: HashMap<String, usize> = self
            .error_patterns
            .iter()
            .take(10)
            .map(|(k, v)| (k.clone(), *v))
            .collect();

        AdaptiveStats {
            adaptation_count: self.adaptation_count,
            total_responses: self.response_history.len(),
            interesting_count: self.success_patterns.len(),
            error_types,
            weights: self.strategy_weights.clone(),
        }
    }
}

impl Default for AdaptiveStrategy {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, serde::Serialize)]
pub struct AdaptiveStats {
    pub adaptation_count: u64,
    pub total_responses: usize,
    pub interesting_count: usize,
    pub error_types: HashMap<String, usize>,
    pub weights: HashMap<String, f64>,
}

pub fn classify_response(db_type: &str, data: &[u8], response_time: Duration) -> ResponseInfo {
    let response_size = data.len();

    if response_time > Duration::from_secs(10) {
        return ResponseInfo {
            response_type: ResponseType::Hang,
            error_code: None,
            error_message: Some("Database hang detected".to_string()),
            response_time,
            response_size,
        };
    }

    if data.is_empty() {
        return ResponseInfo {
            response_type: ResponseType::Crash,
            error_code: None,
            error_message: Some("Empty response - possible crash".to_string()),
            response_time,
            response_size,
        };
    }

    match db_type {
        "mysql" => classify_mysql_response(data, response_time, response_size),
        "postgres" => classify_postgres_response(data, response_time, response_size),
        _ => classify_generic_response(data, response_time, response_size),
    }
}

fn classify_mysql_response(data: &[u8], response_time: Duration, response_size: usize) -> ResponseInfo {
    if data.len() < 5 {
        return ResponseInfo {
            response_type: ResponseType::ParseError,
            error_code: None,
            error_message: Some("Malformed packet".to_string()),
            response_time,
            response_size,
        };
    }

    let packet_type = data[4];

    match packet_type {
        0x00 => ResponseInfo {
            response_type: ResponseType::Success,
            error_code: None,
            error_message: None,
            response_time,
            response_size,
        },
        0xff => {
            let error_code = if data.len() >= 7 {
                u16::from_le_bytes([data[5], data[6]])
            } else {
                0
            };

            let error_msg = if data.len() > 7 {
                String::from_utf8_lossy(&data[7..]).to_string()
            } else {
                "Unknown error".to_string()
            };

            let response_type = match error_code {
                1044 | 1045 | 1046 => ResponseType::ErrorAuth,
                1064 | 1054 | 1146 | 1136 => ResponseType::ErrorSql,
                _ => ResponseType::UnexpectedResponse,
            };

            ResponseInfo {
                response_type,
                error_code: Some(error_code),
                error_message: Some(error_msg),
                response_time,
                response_size,
            }
        }
        _ => ResponseInfo {
            response_type: ResponseType::UnexpectedResponse,
            error_code: Some(packet_type as u16),
            error_message: Some(format!("Unexpected packet type: 0x{:02x}", packet_type)),
            response_time,
            response_size,
        },
    }
}

fn classify_postgres_response(data: &[u8], response_time: Duration, response_size: usize) -> ResponseInfo {
    if data.is_empty() {
        return ResponseInfo {
            response_type: ResponseType::ParseError,
            error_code: None,
            error_message: Some("Empty packet".to_string()),
            response_time,
            response_size,
        };
    }

    let msg_type = data[0] as char;

    match msg_type {
        'E' => {
            let error_str = String::from_utf8_lossy(data).to_string();
            let contains_sql = error_str.contains("syntax") 
                || error_str.contains("parse")
                || error_str.contains("ERROR");
            
            ResponseInfo {
                response_type: if contains_sql { ResponseType::ErrorSql } else { ResponseType::UnexpectedResponse },
                error_code: None,
                error_message: Some(error_str.chars().take(200).collect()),
                response_time,
                response_size,
            }
        }
        'Z' => ResponseInfo {
            response_type: ResponseType::Success,
            error_code: None,
            error_message: None,
            response_time,
            response_size,
        },
        'R' => ResponseInfo {
            response_type: ResponseType::Success,
            error_code: None,
            error_message: None,
            response_time,
            response_size,
        },
        _ => ResponseInfo {
            response_type: ResponseType::UnexpectedResponse,
            error_code: Some(data[0] as u16),
            error_message: Some(format!("PostgreSQL message type: '{}'", msg_type)),
            response_time,
            response_size,
        },
    }
}

fn classify_generic_response(data: &[u8], response_time: Duration, response_size: usize) -> ResponseInfo {
    let response_str = String::from_utf8_lossy(data).to_lowercase();

    if response_str.contains("error") || response_str.contains("invalid") {
        ResponseInfo {
            response_type: ResponseType::ErrorSql,
            error_code: None,
            error_message: Some("Error detected in response".to_string()),
            response_time,
            response_size,
        }
    } else {
        ResponseInfo {
            response_type: ResponseType::Success,
            error_code: None,
            error_message: None,
            response_time,
            response_size,
        }
    }
}
