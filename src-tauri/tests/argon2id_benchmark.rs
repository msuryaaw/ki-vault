//! ST-024: Task 2.9 Argon2id Unlock Latency Benchmark (Windows Native)
//!
//! Measures and characterizes the runtime latency of the locked Argon2id v1 KEK
//! derivation baseline and the full vault unlock flow on native Windows hardware.
//!
//! Locked Cryptographic Baseline v1:
//! - Algorithm: Argon2id v1.3
//! - Memory Cost: 131,072 KiB (128 MiB)
//! - Iteration Count: 3
//! - Parallelism: 4 threads/lanes
//! - Salt: 32 bytes CSPRNG
//! - Output: 32 bytes (256-bit KEK)
//!
//! Benchmark Design:
//! 1. Direct invocation of production `ki_vault_lib::crypto::derive_kek`.
//! 2. Pre-allocation of synthetic passwords and CSPRNG salts outside timed sections.
//! 3. Sequential single-threaded execution to prevent artificial CPU/RAM thrashing.
//! 4. 5 warm-up iterations followed by 50 measured iterations (exceeds 40 minimum).
//! 5. Secondary metric: full end-to-end in-memory `unlock_vault` flow measurement.
//! 6. Zeroization of sensitive key and password buffers.

use std::time::Instant;
use zeroize::Zeroizing;

use ki_vault_lib::crypto::{
    derive_kek, generate_salt, ARGON2_ITERATIONS, ARGON2_KEY_LEN, ARGON2_MEMORY_KIB,
    ARGON2_PARALLELISM,
};
use ki_vault_lib::vault::operations::{create_vault, unlock_vault};
use ki_vault_lib::vault::sqlite::InMemoryDb;

/// Statistical summary of benchmark execution samples.
#[derive(Debug, Clone)]
pub struct BenchmarkStats {
    pub sample_count: usize,
    pub min_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
    pub median_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub std_dev_ms: f64,
    pub total_duration_ms: f64,
    pub raw_samples: Vec<f64>,
}

impl BenchmarkStats {
    pub fn compute(samples: &[f64]) -> Self {
        assert!(!samples.is_empty(), "Cannot compute stats on empty samples");

        let n = samples.len();
        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let min_ms = sorted[0];
        let max_ms = sorted[n - 1];
        let total_duration_ms: f64 = sorted.iter().sum();
        let mean_ms = total_duration_ms / n as f64;

        let median_ms = if n % 2 == 1 {
            sorted[n / 2]
        } else {
            (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
        };

        // Nearest rank method for percentiles
        let p90_idx = ((0.90 * n as f64).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        let p95_idx = ((0.95 * n as f64).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);

        let p90_ms = sorted[p90_idx];
        let p95_ms = sorted[p95_idx];

        let variance = if n > 1 {
            sorted
                .iter()
                .map(|&x| {
                    let diff = x - mean_ms;
                    diff * diff
                })
                .sum::<f64>()
                / (n - 1) as f64
        } else {
            0.0
        };
        let std_dev_ms = variance.sqrt();

        Self {
            sample_count: n,
            min_ms,
            max_ms,
            mean_ms,
            median_ms,
            p90_ms,
            p95_ms,
            std_dev_ms,
            total_duration_ms,
            raw_samples: samples.to_vec(),
        }
    }

    pub fn print_report(&self, title: &str) {
        println!("\n=======================================================");
        println!("  {title}");
        println!("=======================================================");
        println!("  Total Measured Samples: {}", self.sample_count);
        println!("  Minimum Latency:        {:>8.2} ms", self.min_ms);
        println!("  Maximum Latency:        {:>8.2} ms", self.max_ms);
        println!("  Mean Latency:           {:>8.2} ms", self.mean_ms);
        println!("  Median (p50) Latency:   {:>8.2} ms", self.median_ms);
        println!("  p90 Latency:            {:>8.2} ms", self.p90_ms);
        println!("  p95 Latency:            {:>8.2} ms", self.p95_ms);
        println!("  Standard Deviation:     {:>8.2} ms", self.std_dev_ms);
        println!(
            "  Total Elapsed (All):    {:>8.2} ms ({:.2} s)",
            self.total_duration_ms,
            self.total_duration_ms / 1000.0
        );
        println!("-------------------------------------------------------");
        println!("  Raw Samples (ms):");
        for (idx, chunk) in self.raw_samples.chunks(5).enumerate() {
            let row = chunk
                .iter()
                .map(|val| format!("{:>7.2}", val))
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "    [{:>2}..{:>2}]: {}",
                idx * 5 + 1,
                idx * 5 + chunk.len(),
                row
            );
        }
        println!("=======================================================\n");
    }
}

// ============================================================================
// 1. BASELINE CONTRACT VERIFICATION
// ============================================================================

#[test]
fn test_argon2id_baseline_parameter_contract() {
    assert_eq!(
        ARGON2_MEMORY_KIB, 131072,
        "Argon2id memory cost must be exactly 131,072 KiB (128 MiB)"
    );
    assert_eq!(
        ARGON2_ITERATIONS, 3,
        "Argon2id iteration count must be exactly 3"
    );
    assert_eq!(
        ARGON2_PARALLELISM, 4,
        "Argon2id parallelism must be exactly 4 lanes/threads"
    );
    assert_eq!(
        ARGON2_KEY_LEN, 32,
        "Argon2id output KEK length must be exactly 32 bytes"
    );

    let password = Zeroizing::new(b"contract-check-password".to_vec());
    let salt = [77u8; 32];
    let kek = derive_kek(&password, &salt).expect("derive_kek must succeed");
    assert_eq!(kek.len(), 32, "Derived KEK must be exactly 32 bytes");
}

// ============================================================================
// 2. PRIMARY BENCHMARK: PRODUCTION ARGON2ID KEK DERIVATION
// ============================================================================

#[test]
fn test_benchmark_argon2id_kek_derivation() {
    const WARMUP_COUNT: usize = 5;
    const MEASURED_COUNT: usize = 50;

    println!("\nStarting Task 2.9 Argon2id KEK Derivation Benchmark...");
    println!("Configuration: Memory=128 MiB, Iterations=3, Parallelism=4, Output=32B");
    println!("Execution Mode: Sequential Windows Native");

    // Pre-generate synthetic password and salts outside timed sections
    let synthetic_password =
        Zeroizing::new(b"kivault-benchmark-synthetic-master-pass-2026".to_vec());

    let mut warmup_salts = Vec::with_capacity(WARMUP_COUNT);
    for _ in 0..WARMUP_COUNT {
        warmup_salts.push(generate_salt().expect("pre-generate warmup salt"));
    }

    let mut measured_salts = Vec::with_capacity(MEASURED_COUNT);
    for _ in 0..MEASURED_COUNT {
        measured_salts.push(generate_salt().expect("pre-generate measured salt"));
    }

    // 1. Warm-up phase
    println!("\nExecuting {WARMUP_COUNT} warm-up iterations (results discarded)...");
    for (i, salt) in warmup_salts.iter().enumerate() {
        let warm_start = Instant::now();
        let kek = derive_kek(&synthetic_password, salt).expect("warm-up derive_kek failed");
        let warm_elapsed = warm_start.elapsed();
        assert_eq!(kek.len(), 32);
        println!(
            "  Warm-up sample {}/{}: {:.2} ms",
            i + 1,
            WARMUP_COUNT,
            warm_elapsed.as_secs_f64() * 1000.0
        );
    }

    // 2. Measured phase
    println!("\nExecuting {MEASURED_COUNT} measured iterations sequentially...");
    let mut samples = Vec::with_capacity(MEASURED_COUNT);

    for (i, salt) in measured_salts.iter().enumerate() {
        let start = Instant::now();
        let kek = derive_kek(&synthetic_password, salt).expect("measured derive_kek failed");
        let elapsed = start.elapsed();
        assert_eq!(kek.len(), 32);

        let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
        samples.push(elapsed_ms);

        if (i + 1) % 10 == 0 || i + 1 == MEASURED_COUNT {
            println!(
                "  Completed sample {:>2}/{}: {:>7.2} ms",
                i + 1,
                MEASURED_COUNT,
                elapsed_ms
            );
        }
    }

    // 3. Statistical Analysis
    let stats = BenchmarkStats::compute(&samples);
    stats.print_report("PRIMARY BENCHMARK: ARGON2ID KEK DERIVATION (derive_kek)");

    // Invariant assertions: Ensure valid non-zero measurements
    assert_eq!(stats.sample_count, MEASURED_COUNT);
    assert!(stats.min_ms > 0.0, "Min latency must be non-zero");
    assert!(stats.max_ms >= stats.min_ms, "Max latency must be >= min");
    assert!(stats.mean_ms > 0.0, "Mean latency must be non-zero");
}

// ============================================================================
// 3. SECONDARY BENCHMARK: FULL IN-MEMORY VAULT UNLOCK FLOW
// ============================================================================

#[test]
fn test_benchmark_full_vault_unlock_flow() {
    const WARMUP_COUNT: usize = 5;
    const MEASURED_COUNT: usize = 50;

    println!("\nStarting Task 2.9 Full In-Memory Vault Unlock Flow Benchmark...");
    println!("Includes: Header validation, Argon2id KEK, VDK unwrap, PEK derivation, payload decryption, SQLite init");

    // Pre-create synthetic encrypted container in memory
    let synthetic_password =
        Zeroizing::new(b"kivault-benchmark-full-unlock-password-2026".to_vec());
    let empty_db = InMemoryDb::create_empty().expect("create empty in-memory db");
    let initial_payload = empty_db.to_image().expect("serialize empty db image");

    let container_bytes = create_vault(&synthetic_password, 1_700_000_000, 1, 1, &initial_payload)
        .expect("create synthetic test container");

    assert!(
        container_bytes.len() > 100,
        "Container bytes must be valid non-trivial container"
    );

    // 1. Warm-up phase
    println!("\nExecuting {WARMUP_COUNT} full-unlock warm-up iterations...");
    for (i, _) in (0..WARMUP_COUNT).enumerate() {
        let warm_start = Instant::now();
        let unlocked =
            unlock_vault(&container_bytes, &synthetic_password).expect("warm-up unlock failed");
        let warm_elapsed = warm_start.elapsed();
        assert!(unlocked.db.is_open());
        println!(
            "  Full unlock warm-up {}/{}: {:.2} ms",
            i + 1,
            WARMUP_COUNT,
            warm_elapsed.as_secs_f64() * 1000.0
        );
    }

    // 2. Measured phase
    println!("\nExecuting {MEASURED_COUNT} full-unlock measured iterations sequentially...");
    let mut samples = Vec::with_capacity(MEASURED_COUNT);

    for i in 0..MEASURED_COUNT {
        let start = Instant::now();
        let unlocked =
            unlock_vault(&container_bytes, &synthetic_password).expect("measured unlock failed");
        let elapsed = start.elapsed();
        assert!(unlocked.db.is_open());

        let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
        samples.push(elapsed_ms);

        if (i + 1) % 10 == 0 || i + 1 == MEASURED_COUNT {
            println!(
                "  Completed sample {:>2}/{}: {:>7.2} ms",
                i + 1,
                MEASURED_COUNT,
                elapsed_ms
            );
        }
    }

    // 3. Statistical Analysis
    let stats = BenchmarkStats::compute(&samples);
    stats.print_report("SECONDARY BENCHMARK: FULL VAULT UNLOCK FLOW (unlock_vault)");

    // Invariant assertions
    assert_eq!(stats.sample_count, MEASURED_COUNT);
    assert!(stats.min_ms > 0.0);
    assert!(stats.max_ms >= stats.min_ms);
}
