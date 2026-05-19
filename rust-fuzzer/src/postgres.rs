use rand::Rng;
use byteorder::{BigEndian, WriteBytesExt};

pub fn generate_malformed_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let packet_type = rng.gen_range(0..10);

    match packet_type {
        0 => malformed_startup_message(),
        1 => oversized_packet(),
        2 => invalid_message_type(),
        3 => malformed_query(),
        4 => malformed_auth_request(),
        5 => zero_length_packet(),
        6 => nested_strings(),
        7 => invalid_length(),
        8 => partial_packet(),
        _ => random_noise(),
    }
}

fn malformed_startup_message() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    let total_len = rng.gen_range(100..10000);
    packet.write_i32::<BigEndian>(total_len).unwrap();

    let protocol_version = rng.gen::<i32>();
    packet.write_i32::<BigEndian>(protocol_version).unwrap();

    let params = ["user", "database", "application_name", "client_encoding"];
    for _ in 0..rng.gen_range(5..50) {
        if rng.gen_bool(0.7) {
            let param = params[rng.gen_range(0..params.len())];
            packet.extend_from_slice(param.as_bytes());
        } else {
            for _ in 0..rng.gen_range(1..100) {
                packet.push(rng.gen());
            }
        }
        packet.push(0x00);

        for _ in 0..rng.gen_range(0..200) {
            packet.push(rng.gen());
        }
        packet.push(0x00);
    }

    packet.push(0x00);

    packet
}

fn oversized_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(b'Q');

    let oversized_len = rng.gen_range(0x7FFFFFFF..0xFFFFFFFF) as u32;
    packet.write_u32::<BigEndian>(oversized_len).unwrap();

    let payload_size = rng.gen_range(10000..100000);
    for _ in 0..payload_size {
        packet.push(rng.gen());
    }

    packet
}

fn invalid_message_type() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(rng.gen_range(0x80..0xFF));

    let len = rng.gen_range(100..1000);
    packet.write_i32::<BigEndian>(len).unwrap();

    for _ in 0..500 {
        packet.push(rng.gen());
    }

    packet
}

fn malformed_query() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(b'Q');

    let query_len = rng.gen_range(100..10000);
    packet.write_i32::<BigEndian>(query_len).unwrap();

    let injections = [
        "' OR 1=1--",
        "; DROP TABLE students;",
        "UNION SELECT current_user",
        "AND pg_sleep(10)",
        "COPY (SELECT '') TO PROGRAM 'cmd'",
    ];

    for _ in 0..rng.gen_range(10..200) {
        if rng.gen_bool(0.25) {
            let inj = injections[rng.gen_range(0..injections.len())];
            packet.extend_from_slice(inj.as_bytes());
        } else {
            for _ in 0..rng.gen_range(1..100) {
                packet.push(rng.gen());
            }
        }
    }

    packet.push(0x00);

    packet
}

fn malformed_auth_request() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(b'p');

    let len = rng.gen_range(100..5000);
    packet.write_i32::<BigEndian>(len).unwrap();

    for _ in 0..rng.gen_range(100..2000) {
        packet.push(rng.gen());
    }

    packet.push(0x00);

    packet
}

fn zero_length_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(b'X');
    packet.write_i32::<BigEndian>(0).unwrap();

    for _ in 0..rng.gen_range(0..200) {
        packet.push(rng.gen());
    }

    packet
}

fn nested_strings() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(b'Q');
    packet.write_i32::<BigEndian>(5000).unwrap();

    for _ in 0..50 {
        for _ in 0..rng.gen_range(1..50) {
            packet.push(rng.gen());
        }
        packet.push(0x00);
    }

    packet
}

fn invalid_length() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(b'D');
    packet.write_i32::<BigEndian>(rng.gen_range(-1000..0)).unwrap();

    for _ in 0..1000 {
        packet.push(rng.gen());
    }

    packet
}

fn partial_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.push(b'B');
    packet.write_i32::<BigEndian>(1000).unwrap();

    let partial_len = rng.gen_range(5..50);
    for _ in 0..partial_len {
        packet.push(rng.gen());
    }

    packet
}

fn random_noise() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    let size = rng.gen_range(1..50000);
    for _ in 0..size {
        packet.push(rng.gen());
    }

    packet
}
