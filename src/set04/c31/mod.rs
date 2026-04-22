// Implement and break HMAC-SHA1 with an artificial timing leak
pub mod server;

use axum::http::StatusCode;
use reqwest::Client;
use tokio::sync::Semaphore;

use std::sync::Arc;

const HMAC_DIGEST_SIZE: usize = 20;

const INITIAL_SAMPLES: usize = 3;
const REFINED_SAMPLES: usize = 6;
const TOP_K: usize = 3;
const MAX_CONCURRENCY: usize = 8;

enum SampleMeasurement {
    Times(Vec<u128>),
    SuccessResponse,
}

pub async fn hmac_sha1_timing_attack(
    file: &str,
    address: &str,
) -> Result<[u8; HMAC_DIGEST_SIZE], [u8; HMAC_DIGEST_SIZE]> {
    let client = Client::new();
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENCY));

    let mut signature = [0u8; HMAC_DIGEST_SIZE];

    for i in 0..HMAC_DIGEST_SIZE {
        // Vec(candidate, samples)
        let mut stats: Vec<(u8, Vec<u128>)> = Vec::with_capacity(256);

        // Coarse search, with a few samples, over each candidate byte.
        for candidate in 0u8..=255 {
            let mut trial = signature;
            trial[i] = candidate;

            match measure_samples(&client, &semaphore, address, file, &trial, INITIAL_SAMPLES).await
            {
                SampleMeasurement::Times(samples) => {
                    stats.push((candidate, samples));
                }
                SampleMeasurement::SuccessResponse => {
                    signature[i] = candidate;
                    return Ok(signature);
                }
            }
        }

        // Sort by median time taken, and rerun the top K candidates (i.e., the
        // candidates that took the longest to compute).
        stats.sort_by_key(|(_, samples)| std::cmp::Reverse(median(samples)));
        let mut refined = stats[..TOP_K].to_vec();
        for (candidate, _) in stats.iter_mut().take(TOP_K) {
            let mut trial = signature;
            trial[i] = *candidate;

            match measure_samples(&client, &semaphore, address, file, &trial, REFINED_SAMPLES).await
            {
                SampleMeasurement::Times(samples) => {
                    refined.push((*candidate, samples));
                }
                SampleMeasurement::SuccessResponse => {
                    signature[i] = *candidate;
                    return Ok(signature);
                }
            }
        }

        // Use the candidate with the highest median time.
        refined.sort_by_key(|(_, samples)| std::cmp::Reverse(median(samples)));
        let best_byte = stats[0].0;
        signature[i] = best_byte;

        println!("Recovered byte {}: {:02x}", i, best_byte);
    }

    Err(signature)
}

async fn measure_samples(
    client: &Client,
    semaphore: &Arc<Semaphore>,
    address: &str,
    file: &str,
    signature: &[u8],
    samples: usize,
) -> SampleMeasurement {
    let hex_sig = bytes_to_hex(signature);
    let uri = format!("{}/test?file={}&signature={}", address, file, hex_sig);

    let mut results = Vec::with_capacity(samples);

    for _ in 0..samples {
        let permit = semaphore.acquire().await.unwrap();

        let start = tokio::time::Instant::now();
        // let _ = client.get(&uri).send().await;
        let response = client.get(&uri).send().await;
        if let Ok(r) = response {
            if r.status() == StatusCode::OK {
                return SampleMeasurement::SuccessResponse;
            }
        }
        let elapsed = start.elapsed().as_nanos();

        drop(permit);
        results.push(elapsed);
    }

    SampleMeasurement::Times(results)
}

fn median(values: &[u128]) -> u128 {
    let mut sorted = values.to_vec();
    sorted.sort();
    let median_key = (sorted.len() - 1) / 2;
    let median = sorted.get(median_key).expect("invalid key");
    *median
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .fold(String::new(), |s, hb| s + &hb)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{random_bytes_with_seed, server, HmacSha1};

    // This takes a minute or two to run, so skip when running tests.
    #[ignore]
    #[tokio::test]
    async fn test_valid_signature() {
        let key = random_bytes_with_seed::<64>(101);
        let compare_delay = std::time::Duration::from_millis(1);
        let request_handler = server::HmacSha1RequestHandler::new(&key, compare_delay);
        let addr = server::spawn_server("127.0.0.1:9000", &request_handler).await;
        let file = "file";

        let expected_mac = HmacSha1::digest_message(&key, file.as_bytes());
        println!("expected_mac: {:x?}", expected_mac);
        let mac = hmac_sha1_timing_attack(file, addr.as_str()).await;

        assert_eq!(mac, Ok(expected_mac));
    }
}
