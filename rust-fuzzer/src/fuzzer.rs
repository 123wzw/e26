use rand::Rng;

pub fn generate_random_payload(max_size: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let size = rng.gen_range(1..max_size);
    let mut payload = Vec::with_capacity(size);

    for _ in 0..size {
        payload.push(rng.gen());
    }

    payload
}

pub fn fuzz_string(s: &str) -> String {
    let mut rng = rand::thread_rng();
    let mut bytes: Vec<u8> = s.as_bytes().to_vec();

    let num_mutations = rng.gen_range(1..=5);
    for _ in 0..num_mutations {
        let mutation_type = rng.gen_range(0..5);

        match mutation_type {
            0 if !bytes.is_empty() => {}
            0 => {
                let idx = rng.gen_range(0..bytes.len());
                bytes[idx] = rng.gen();
            }
            1 => {
                let idx = rng.gen_range(0..=bytes.len());
                bytes.insert(idx, rng.gen());
            }
            2 if !bytes.is_empty() => {
                let idx = rng.gen_range(0..bytes.len());
                bytes.remove(idx);
            }
            3 => {
                for byte in bytes.iter_mut() {
                    if rng.gen_bool(0.1) {
                        *byte = rng.gen();
                    }
                }
            }
            _ => {
                bytes.extend_from_slice(&generate_random_payload(100));
            }
        }
    }

    String::from_utf8_lossy(&bytes).to_string()
}

pub fn fuzz_number<T: rand::distributions::uniform::SampleUniform + Copy>(
    val: T,
    min: T,
    max: T,
) -> T {
    let mut rng = rand::thread_rng();
    if rng.gen_bool(0.3) {
        rng.gen_range(min..=max)
    } else {
        val
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_random_payload() {
        let payload = generate_random_payload(100);
        assert!(!payload.is_empty());
        assert!(payload.len() <= 100);
    }

    #[test]
    fn test_fuzz_string() {
        let original = "SELECT * FROM users";
        let fuzzed = fuzz_string(original);
        assert_ne!(original, fuzzed);
    }
}
