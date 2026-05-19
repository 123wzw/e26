use rand::Rng;
use rand::prelude::SliceRandom;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MutatorStage {
    Deterministic,
    Random,
    Splicing,
    Auto,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MutationStats {
    pub deterministic: u64,
    pub random: u64,
    pub splicing: u64,
    pub interesting: u64,
    pub crashes: u64,
}

impl MutationStats {
    pub fn new() -> Self {
        MutationStats {
            deterministic: 0,
            random: 0,
            splicing: 0,
            interesting: 0,
            crashes: 0,
        }
    }
}

pub struct Mutator {
    stage: MutatorStage,
    stats: MutationStats,
    interesting_bytes: Vec<u8>,
    max_length: usize,
    rng: rand::rngs::ThreadRng,
}

impl Mutator {
    pub fn new() -> Self {
        let interesting_bytes = vec![
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x1f, 0x20, 0x7f, 0x80, 0xff,
            b'\'', b'"', b'\\', b';', b'(', b')', b'[', b']', b'{', b'}',
            b'<', b'>', b'&', b'|', b'^', b'$', b'%', b'@', b'!', b'?',
        ];

        Mutator {
            stage: MutatorStage::Auto,
            stats: MutationStats::new(),
            interesting_bytes,
            max_length: 65536,
            rng: rand::thread_rng(),
        }
    }

    pub fn mutate(&mut self, data: &[u8]) -> Vec<u8> {
        let stage = if self.stage == MutatorStage::Auto {
            let roll: f64 = self.rng.gen();
            if roll < 0.3 {
                MutatorStage::Deterministic
            } else if roll < 0.8 {
                MutatorStage::Random
            } else {
                MutatorStage::Splicing
            }
        } else {
            self.stage
        };

        match stage {
            MutatorStage::Deterministic => {
                self.stats.deterministic += 1;
                self.deterministic_mutate(data)
            }
            MutatorStage::Random => {
                self.stats.random += 1;
                self.random_mutate(data)
            }
            MutatorStage::Splicing => {
                self.stats.splicing += 1;
                self.splice_mutate(data)
            }
            MutatorStage::Auto => unreachable!(),
        }
    }

    fn deterministic_mutate(&mut self, data: &[u8]) -> Vec<u8> {
        let mut result = data.to_vec();
        let mutation_type = self.rng.gen_range(0..8);

        match mutation_type {
            0 => self.bit_flip(&mut result),
            1 => self.byte_flip(&mut result),
            2 => self.arithmetic_inc(&mut result),
            3 => self.arithmetic_dec(&mut result),
            4 => self.interesting_value(&mut result),
            5 => self.dictionary_overwrite(&mut result),
            6 => self.overwrite_with_zero(&mut result),
            7 => self.clone_bytes(&mut result),
            _ => {}
        }

        result
    }

    fn bit_flip(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let idx = self.rng.gen_range(0..data.len());
        let bit = self.rng.gen_range(0..8);
        data[idx] ^= 1 << bit;
    }

    fn byte_flip(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let idx = self.rng.gen_range(0..data.len());
        data[idx] ^= 0xff;
    }

    fn arithmetic_inc(&mut self, data: &mut [u8]) {
        if data.len() < 2 {
            return;
        }
        let idx = self.rng.gen_range(0..data.len() - 1);
        let value = u16::from_le_bytes([data[idx], data[idx + 1]]);
        let add: u16 = self.rng.gen_range(1..32);
        let new_value = value.wrapping_add(add);
        let bytes = new_value.to_le_bytes();
        data[idx] = bytes[0];
        data[idx + 1] = bytes[1];
    }

    fn arithmetic_dec(&mut self, data: &mut [u8]) {
        if data.len() < 2 {
            return;
        }
        let idx = self.rng.gen_range(0..data.len() - 1);
        let value = u16::from_le_bytes([data[idx], data[idx + 1]]);
        let sub: u16 = self.rng.gen_range(1..32);
        let new_value = value.wrapping_sub(sub);
        let bytes = new_value.to_le_bytes();
        data[idx] = bytes[0];
        data[idx + 1] = bytes[1];
    }

    fn interesting_value(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let idx = self.rng.gen_range(0..data.len());
        let &value = self.interesting_bytes.choose(&mut self.rng).unwrap();
        data[idx] = value;
    }

    fn dictionary_overwrite(&mut self, data: &mut [u8]) {
        let keywords = [
            b"SELECT", b"INSERT", b"UPDATE", b"DELETE", b"DROP", b"UNION",
            b"OR 1=1", b"AND 1=1", b"--", b"/*", b"*/", b"@@", b"version",
            b"SLEEP", b"BENCHMARK", b"EXEC", b"EXECUTE", b"sp_", b"xp_",
        ];

        if data.len() < 4 {
            return;
        }

        let &keyword = keywords.choose(&mut self.rng).unwrap();
        let idx = self.rng.gen_range(0..data.len().saturating_sub(keyword.len()));
        
        for (i, &byte) in keyword.iter().enumerate() {
            if idx + i < data.len() {
                data[idx + i] = byte;
            }
        }
    }

    fn overwrite_with_zero(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let idx = self.rng.gen_range(0..data.len());
        let len = self.rng.gen_range(1..=std::cmp::min(16, data.len() - idx));
        for i in idx..idx + len {
            data[i] = 0;
        }
    }

    fn clone_bytes(&mut self, data: &mut [u8]) {
        if data.len() < 4 {
            return;
        }
        let src = self.rng.gen_range(0..data.len() - 2);
        let dst = self.rng.gen_range(0..data.len() - 2);
        let len = self.rng.gen_range(2..=std::cmp::min(8, data.len() - src.max(dst)));
        for i in 0..len {
            if dst + i < data.len() && src + i < data.len() {
                data[dst + i] = data[src + i];
            }
        }
    }

    fn random_mutate(&mut self, data: &[u8]) -> Vec<u8> {
        let mut result = data.to_vec();
        let num_mutations = self.rng.gen_range(1..16);

        for _ in 0..num_mutations {
            let mutation_type = self.rng.gen_range(0..10);
            match mutation_type {
                0 => self.random_bit_flip(&mut result),
                1 => self.random_byte_insert(&mut result),
                2 => self.random_byte_delete(&mut result),
                3 => self.random_block_duplicate(&mut result),
                4 => self.random_block_delete(&mut result),
                5 => self.random_block_move(&mut result),
                6 => self.random_byte_set(&mut result),
                7 => self.random_swap(&mut result),
                8 => self.add_random_bytes(&mut result),
                9 => self.insert_repeat(&mut result),
                _ => {}
            }
        }

        if result.len() > self.max_length {
            result.truncate(self.max_length);
        }

        result
    }

    fn random_bit_flip(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let num_flips = self.rng.gen_range(1..=8);
        for _ in 0..num_flips {
            let idx = self.rng.gen_range(0..data.len());
            let bit = self.rng.gen_range(0..8);
            data[idx] ^= 1 << bit;
        }
    }

    fn random_byte_insert(&mut self, data: &mut Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let idx = self.rng.gen_range(0..=data.len());
        let byte = self.rng.gen();
        data.insert(idx, byte);
    }

    fn random_byte_delete(&mut self, data: &mut Vec<u8>) {
        if data.len() < 2 {
            return;
        }
        let idx = self.rng.gen_range(0..data.len());
        data.remove(idx);
    }

    fn random_block_duplicate(&mut self, data: &mut Vec<u8>) {
        if data.len() < 4 {
            return;
        }
        let block_size = self.rng.gen_range(2..=std::cmp::min(64, data.len()));
        let src = self.rng.gen_range(0..data.len() - block_size + 1);
        let dst = self.rng.gen_range(0..=data.len());
        let block: Vec<u8> = data[src..src + block_size].to_vec();
        data.splice(dst..dst, block);
    }

    fn random_block_delete(&mut self, data: &mut Vec<u8>) {
        if data.len() < 4 {
            return;
        }
        let block_size = self.rng.gen_range(2..=std::cmp::min(32, data.len()));
        let src = self.rng.gen_range(0..data.len() - block_size + 1);
        data.drain(src..src + block_size);
    }

    fn random_block_move(&mut self, data: &mut Vec<u8>) {
        if data.len() < 4 {
            return;
        }
        let block_size = self.rng.gen_range(2..=std::cmp::min(32, data.len()));
        let src = self.rng.gen_range(0..data.len() - block_size + 1);
        let block: Vec<u8> = data.drain(src..src + block_size).collect();
        let dst = self.rng.gen_range(0..=data.len());
        data.splice(dst..dst, block);
    }

    fn random_byte_set(&mut self, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let idx = self.rng.gen_range(0..data.len());
        let value = self.rng.gen();
        data[idx] = value;
    }

    fn random_swap(&mut self, data: &mut [u8]) {
        if data.len() < 2 {
            return;
        }
        let i = self.rng.gen_range(0..data.len());
        let j = self.rng.gen_range(0..data.len());
        data.swap(i, j);
    }

    fn add_random_bytes(&mut self, data: &mut Vec<u8>) {
        let num = self.rng.gen_range(1..=128);
        for _ in 0..num {
            data.push(self.rng.gen());
        }
    }

    fn insert_repeat(&mut self, data: &mut Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let idx = self.rng.gen_range(0..=data.len());
        let byte = self.rng.gen();
        let count = self.rng.gen_range(2..=64);
        for _ in 0..count {
            data.insert(idx, byte);
        }
    }

    fn splice_mutate(&mut self, data: &[u8]) -> Vec<u8> {
        if data.len() < 4 {
            return self.random_mutate(data);
        }

        let mut result = data.to_vec();
        let split_point = self.rng.gen_range(1..data.len() - 1);
        
        let prefix_len = self.rng.gen_range(1..=split_point);
        let suffix_start = self.rng.gen_range(split_point..data.len());
        
        let mut new_result = Vec::with_capacity(data.len() + 64);
        new_result.extend_from_slice(&data[0..prefix_len]);
        
        for _ in 0..self.rng.gen_range(0..32) {
            new_result.push(self.rng.gen());
        }
        
        new_result.extend_from_slice(&data[suffix_start..]);
        
        self.random_mutate(&new_result)
    }

    pub fn get_stats(&self) -> &MutationStats {
        &self.stats
    }

    pub fn record_interesting(&mut self) {
        self.stats.interesting += 1;
    }

    pub fn record_crash(&mut self) {
        self.stats.crashes += 1;
    }
}

impl Default for Mutator {
    fn default() -> Self {
        Self::new()
    }
}

pub struct CorpusMinimizer {
    seen_hashes: HashSet<u64>,
    interesting_inputs: Vec<(Vec<u8>, String)>,
    crash_inputs: Vec<(Vec<u8>, String)>,
}

impl CorpusMinimizer {
    pub fn new() -> Self {
        CorpusMinimizer {
            seen_hashes: HashSet::new(),
            interesting_inputs: Vec::new(),
            crash_inputs: Vec::new(),
        }
    }

    pub fn hash_input(&self, data: &[u8]) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        
        let mut hasher = DefaultHasher::new();
        data.hash(&mut hasher);
        hasher.finish()
    }

    pub fn is_unique(&mut self, data: &[u8]) -> bool {
        let hash = self.hash_input(data);
        self.seen_hashes.insert(hash)
    }

    pub fn add_interesting(&mut self, data: &[u8], reason: String) {
        if self.is_unique(data) {
            self.interesting_inputs.push((data.to_vec(), reason));
        }
    }

    pub fn add_crash(&mut self, data: &[u8], reason: String) {
        self.crash_inputs.push((data.to_vec(), reason));
    }

    pub fn minimize_corpus(&self) -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        let mut seen = HashSet::new();

        for (input, _) in &self.interesting_inputs {
            let hash = self.hash_input(input);
            if !seen.contains(&hash) {
                seen.insert(hash);
                result.push(input.clone());
            }
        }

        result
    }

    pub fn get_crashes(&self) -> &[(Vec<u8>, String)] {
        &self.crash_inputs
    }

    pub fn get_smallest_crash(&self) -> Option<(&[u8], &str)> {
        self.crash_inputs
            .iter()
            .min_by_key(|(data, _)| data.len())
            .map(|(data, reason)| (data.as_slice(), reason.as_str()))
    }

    pub fn stats(&self) -> (usize, usize) {
        (self.interesting_inputs.len(), self.crash_inputs.len())
    }

    pub fn clear(&mut self) {
        self.seen_hashes.clear();
        self.interesting_inputs.clear();
        self.crash_inputs.clear();
    }
}
