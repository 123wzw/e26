use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

mod mysql;
mod postgres;
mod fuzzer;
mod mutator;
mod coverage;

use mutator::{Mutator, CorpusMinimizer, MutationStats};
use coverage::{CoverageStats, AdaptiveStrategy, classify_response};

#[derive(Debug, serde::Deserialize)]
struct Config {
    target_ip: String,
    port: u16,
    db_type: String,
    duration: u64,
}

#[derive(Debug, serde::Serialize)]
struct LogEntry {
    timestamp: String,
    level: String,
    message: String,
    payload: Option<String>,
    stack_trace: Option<String>,
}

impl LogEntry {
    fn new(level: &str, message: &str) -> Self {
        LogEntry {
            timestamp: chrono::Local::now().to_rfc3339(),
            level: level.to_string(),
            message: message.to_string(),
            payload: None,
            stack_trace: None,
        }
    }

    fn with_payload(mut self, payload: &[u8]) -> Self {
        let mut hex_str = hex::encode(payload);
        if hex_str.len() > 512 {
            hex_str.truncate(512);
            hex_str.push_str("...(truncated)");
        }
        self.payload = Some(hex_str);
        self
    }

    fn with_stack_trace(mut self, stack: &str) -> Self {
        let clean_stack = clean_stack_trace(stack);
        self.stack_trace = Some(clean_stack);
        self
    }
}

fn clean_stack_trace(stack: &str) -> String {
    let cleaned: String = stack
        .chars()
        .filter(|c| c.is_ascii_graphic() || c.is_whitespace())
        .collect();
    
    if cleaned.len() > 4096 {
        let mut truncated = cleaned.chars().take(4096).collect::<String>();
        truncated.push_str("\n...(stack trace truncated due to size)");
        truncated
    } else {
        cleaned
    }
}

async fn test_connection(ip: &str, port: u16) -> bool {
    match timeout(Duration::from_millis(500), TcpStream::connect((ip, port))).await {
        Ok(Ok(_)) => true,
        _ => false,
    }
}

async fn send_payload_with_retry(
    ip: &str,
    port: u16,
    payload: &[u8],
    semaphore: Arc<Semaphore>,
) -> Result<(), String> {
    let _permit = semaphore.acquire().await.map_err(|e| e.to_string())?;
    
    match timeout(Duration::from_millis(1500), async {
        let mut stream = TcpStream::connect((ip, port)).await?;
        stream.set_nodelay(true)?;
        
        stream.write_all(payload).await?;
        stream.flush().await?;

        let mut buf = [0u8; 1024];
        let _ = timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
        
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    }).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("Operation timed out".to_string()),
    }
}

async fn send_payload_with_response(
    ip: &str,
    port: u16,
    payload: &[u8],
    semaphore: Arc<Semaphore>,
) -> Result<(Vec<u8>, Duration), String> {
    let _permit = semaphore.acquire().await.map_err(|e| e.to_string())?;
    let start_time = Instant::now();
    
    match timeout(Duration::from_millis(1500), async {
        let mut stream = TcpStream::connect((ip, port)).await?;
        stream.set_nodelay(true)?;
        
        stream.write_all(payload).await?;
        stream.flush().await?;

        let mut response = Vec::new();
        let mut buf = [0u8; 4096];
        
        match timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                response.extend_from_slice(&buf[..n]);
            }
            _ => {}
        }
        
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(response)
    }).await {
        Ok(Ok(data)) => Ok((data, start_time.elapsed())),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("Operation timed out".to_string()),
    }
}

async fn run_fuzzing(config: Config) {
    let start_msg = LogEntry::new("INFO", &format!(
        "Starting fuzzing on {}:{} ({}) with intelligent mutation", 
        config.target_ip, config.port, config.db_type
    ));
    println!("{}", serde_json::to_string(&start_msg).unwrap());

    if !test_connection(&config.target_ip, config.port).await {
        let err_msg = LogEntry::new("ERROR", "Cannot connect to target database");
        println!("{}", serde_json::to_string(&err_msg).unwrap());
        return;
    }

    let start = Instant::now();
    let mut count = 0;
    let mut error_count = 0;
    let mut last_stats = start;
    let mut last_adaptation = start;
    
    let semaphore = Arc::new(Semaphore::new(2));
    let mut mutator = Mutator::new();
    let mut corpus = CorpusMinimizer::new();
    let mut coverage = CoverageStats::new();
    let mut adaptive = AdaptiveStrategy::new();

    let mut base_payload = match config.db_type.as_str() {
        "mysql" => mysql::generate_malformed_packet(),
        "postgres" => postgres::generate_malformed_packet(),
        _ => fuzzer::generate_random_payload(1024),
    };

    while start.elapsed().as_secs() < config.duration {
        count += 1;
        
        let strategy = adaptive.get_next_strategy();
        let payload = match strategy {
            "deterministic" => mutator.deterministic_mutate(&base_payload),
            "splicing" => mutator.splice_mutate(&base_payload),
            _ => mutator.random_mutate(&base_payload),
        };

        let send_start = Instant::now();
        let result = send_payload_with_response(&config.target_ip, config.port, &payload, semaphore.clone()).await;

        match result {
            Ok((response_data, response_time)) => {
                let response_info = classify_response(&config.db_type, &response_data, response_time);
                
                if adaptive.is_interesting_response(&response_info) {
                    coverage.record_point();
                    corpus.add_interesting(&payload, format!("{:?}", response_info.response_type));
                    mutator.record_interesting();
                }

                adaptive.record_response(response_info, &payload);

                if count % 50 == 0 {
                    if !test_connection(&config.target_ip, config.port).await {
                        corpus.add_crash(&payload, "Connection refused - crash detected".to_string());
                        mutator.record_crash();

                        let crash_stack = format!(
                            "Database connection refused after payload #{} injection\n\
                            Target: {}:{}\n\
                            Payload size: {} bytes\n\
                            Total coverage points: {}\n\
                            Strategy used: {}",
                            count, config.target_ip, config.port, payload.len(), 
                            coverage.total_points, strategy
                        );
                        let crash_log = LogEntry::new("CRITICAL", "Database crash detected!")
                            .with_payload(&payload)
                            .with_stack_trace(&crash_stack);
                        println!("{}", serde_json::to_string(&crash_log).unwrap());
                        break;
                    }
                }
            }
            Err(e) => {
                error_count += 1;
            }
        }

        if last_adaptation.elapsed() >= Duration::from_secs(5) {
            let coverage_rate = coverage.get_coverage_rate(Duration::from_secs(30));
            adaptive.adapt_strategy(coverage_rate);
            last_adaptation = Instant::now();

            let adaptive_stats = adaptive.get_stats();
            let stats_log = LogEntry::new("INFO", &format!(
                "Strategy adapted - Coverage rate: {:.2}/s, Deterministic: {:.1}%, Random: {:.1}%, Splicing: {:.1}%",
                coverage_rate,
                adaptive_stats.weights.get("deterministic").unwrap_or(&0.0) * 100.0,
                adaptive_stats.weights.get("random").unwrap_or(&0.0) * 100.0,
                adaptive_stats.weights.get("splicing").unwrap_or(&0.0) * 100.0
            ));
            println!("{}", serde_json::to_string(&stats_log).unwrap());
        }

        if last_stats.elapsed() >= Duration::from_secs(2) {
            let (corpus_size, crash_count) = corpus.stats();
            let stats = mutator.get_stats();
            let coverage_data = coverage.get_coverage_data();
            
            let stats_log = LogEntry::new("STATS", &format!(
                "Payload: {}, Corpus: {}, Crashes: {}, Coverage: {}",
                count, corpus_size, crash_count, coverage.total_points
            ));
            
            let mut stats_json = serde_json::to_value(&stats_log).unwrap();
            stats_json["coverage_data"] = serde_json::to_value(&coverage_data).unwrap();
            stats_json["mutation_stats"] = serde_json::to_value(stats).unwrap();
            stats_json["corpus_size"] = corpus_size.into();
            stats_json["crash_count"] = crash_count.into();
            stats_json["total_coverage"] = coverage.total_points.into();
            
            println!("{}", stats_json);
            last_stats = Instant::now();
        }

        if count % 20 == 0 {
            let interesting = adaptive.get_suggested_payloads(3);
            if !interesting.is_empty() {
                base_payload = interesting[0].clone();
            }
        }

        sleep(Duration::from_millis(200)).await;
    }

    let (corpus_size, crash_count) = corpus.stats();
    
    if let Some((smallest_crash, reason)) = corpus.get_smallest_crash() {
        let crash_export = LogEntry::new("EXPORT_CRASH", &format!(
            "Smallest crash payload ({} bytes): {}", smallest_crash.len(), reason
        )).with_payload(smallest_crash);
        println!("{}", serde_json::to_string(&crash_export).unwrap());
    }

    let done_log = LogEntry::new("INFO", &format!(
        "Fuzzing completed. Total payloads: {}, Corpus size: {}, Crashes: {}, Coverage: {}", 
        count, corpus_size, crash_count, coverage.total_points
    ));
    println!("{}", serde_json::to_string(&done_log).unwrap());
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    
    if args.len() < 2 {
        eprintln!("Usage: db_fuzzer <config_json>");
        std::process::exit(1);
    }

    let config: Config = match serde_json::from_str(&args[1]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Config parse error: {}", e);
            std::process::exit(1);
        }
    };

    run_fuzzing(config).await;
}
