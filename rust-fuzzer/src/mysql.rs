use rand::Rng;
use byteorder::{LittleEndian, WriteBytesExt};

pub fn generate_malformed_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let packet_type = rng.gen_range(0..10);

    match packet_type {
        0 => malformed_handshake_response(),
        1 => oversized_packet(),
        2 => invalid_length_encoding(),
        3 => sql_injection_style(),
        4 => malformed_auth_packet(),
        5 => zero_length_packet(),
        6 => nested_length_encoding(),
        7 => invalid_command_code(),
        8 => partial_packet(),
        _ => random_noise(),
    }
}

fn malformed_handshake_response() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    let packet_len = rng.gen_range(1..10000);
    packet.write_u24::<LittleEndian>(packet_len).unwrap();
    packet.push(0x01);

    let capabilities = rng.gen::<u32>();
    packet.write_u32::<LittleEndian>(capabilities).unwrap();

    let max_packet = rng.gen::<u32>();
    packet.write_u32::<LittleEndian>(max_packet).unwrap();

    let charset = rng.gen::<u8>();
    packet.push(charset);

    for _ in 0..23 {
        packet.push(0x00);
    }

    let username_len = rng.gen_range(0..100);
    for _ in 0..username_len {
        packet.push(rng.gen());
    }
    packet.push(0x00);

    let auth_len = rng.gen_range(0..255);
    packet.push(auth_len as u8);
    for _ in 0..auth_len {
        packet.push(rng.gen());
    }

    let db_name_len = rng.gen_range(50..200);
    for _ in 0..db_name_len {
        packet.push(rng.gen());
    }

    packet
}

fn oversized_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    let oversized_len = rng.gen_range(0xFFFFFF..0xFFFFFFFF) as u32;
    packet.write_u24::<LittleEndian>((oversized_len & 0xFFFFFF) as u32).unwrap();
    packet.push(rng.gen());

    let payload_size = rng.gen_range(10000..50000);
    for _ in 0..payload_size {
        packet.push(rng.gen());
    }

    packet
}

fn invalid_length_encoding() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.write_u24::<LittleEndian>(1000).unwrap();
    packet.push(0x03);

    for _ in 0..10 {
        let len_encoding = match rng.gen_range(0..4) {
            0 => 0xFC,
            1 => 0xFD,
            2 => 0xFE,
            _ => 0xFF,
        };
        packet.push(len_encoding);
        for _ in 0..rng.gen_range(1..5) {
            packet.push(rng.gen());
        }
    }

    for _ in 0..500 {
        packet.push(rng.gen());
    }

    packet
}

fn sql_injection_style() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.write_u24::<LittleEndian>(5000).unwrap();
    packet.push(0x03);

    let injections = [
        "' OR '1'='1",
        "'; DROP TABLE users;",
        "UNION SELECT version()",
        "AND SLEEP(10)",
        "' UNION ALL SELECT NULL,NULL,NULL--",
    ];

    for _ in 0..100 {
        if rng.gen_bool(0.3) {
            let inj = injections[rng.gen_range(0..injections.len())];
            packet.extend_from_slice(inj.as_bytes());
        } else {
            for _ in 0..rng.gen_range(1..50) {
                packet.push(rng.gen());
            }
        }
    }

    packet
}

fn malformed_auth_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.write_u24::<LittleEndian>(500).unwrap();
    packet.push(0x02);

    let auth_plugin_name_len = rng.gen_range(250..500);
    for _ in 0..auth_plugin_name_len {
        packet.push(rng.gen());
    }
    packet.push(0x00);

    for _ in 0..1000 {
        packet.push(rng.gen());
    }

    packet
}

fn zero_length_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.write_u24::<LittleEndian>(0).unwrap();
    packet.push(0x00);

    for _ in 0..rng.gen_range(0..100) {
        packet.push(rng.gen());
    }

    packet
}

fn nested_length_encoding() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.write_u24::<LittleEndian>(2000).unwrap();
    packet.push(0x03);

    for _ in 0..20 {
        packet.push(0xFC);
        packet.write_u16::<LittleEndian>(rng.gen()).unwrap();
    }

    for _ in 0..500 {
        packet.push(rng.gen());
    }

    packet
}

fn invalid_command_code() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    packet.write_u24::<LittleEndian>(1000).unwrap();
    packet.push(rng.gen_range(0x20..0xFF));

    for _ in 0..1000 {
        packet.push(rng.gen());
    }

    packet
}

fn partial_packet() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    let full_len = rng.gen_range(100..1000);
    packet.write_u24::<LittleEndian>(full_len).unwrap();
    packet.push(0x03);

    let partial_len = rng.gen_range(10..50);
    for _ in 0..partial_len {
        packet.push(rng.gen());
    }

    packet
}

fn random_noise() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();

    let size = rng.gen_range(1..10000);
    for _ in 0..size {
        packet.push(rng.gen());
    }

    packet
}
