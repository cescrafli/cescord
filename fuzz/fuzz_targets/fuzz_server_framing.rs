#![cfg_attr(not(windows), no_main)]

use cescord_crypto::transport::DirectionalStreamState;
use cescord_fuzz::{fuzz_server_identity, fuzz_target, fuzz_transport_keys};
use cescord_server::connection::{decode_preauth_client_hello_step, process_postauth_frame_step};
use cescord_server::rate_limit::TokenBucket;
use cescord_server::text_plane::{
    PendingUpload, append_upload_chunk_step, start_upload_reassembly_step,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let _ = decode_preauth_client_hello_step(rest, fuzz_server_identity());
        }
        1 => {
            let keys = fuzz_transport_keys();
            let mut tcp_rx =
                DirectionalStreamState::new(keys.c2s_tcp_cipher, keys.rekey_chain_key, "c2s");
            let mut bucket = TokenBucket::new(40.0);
            let mut rekey_bucket = TokenBucket::new(8.0);
            let mut cursor = rest;
            for _ in 0..8 {
                if cursor.len() < 4 {
                    break;
                }
                let len = u32::from_le_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
                cursor = &cursor[4..];
                if len == 0 || len > cursor.len() {
                    break;
                }
                let frame = &cursor[..len];
                cursor = &cursor[len..];
                if process_postauth_frame_step(frame, &mut tcp_rx, &mut bucket, &mut rekey_bucket)
                    .is_err()
                {
                    break;
                }
            }
        }
        _ => {
            let global_bytes = Arc::new(AtomicUsize::new(0));
            let global_cap = 16 * 1024 * 1024;
            let mut pending: HashMap<u64, PendingUpload> = HashMap::new();
            let mut cursor = rest;
            for _ in 0..16 {
                let Some((&op, tail)) = cursor.split_first() else {
                    break;
                };
                cursor = tail;
                match op % 3 {
                    0 => {
                        if cursor.len() < 6 {
                            break;
                        }
                        let tid = u64::from(cursor[0] % 4);
                        let total =
                            u32::from_le_bytes([cursor[1], cursor[2], cursor[3], cursor[4]]) as u64;
                        cursor = &cursor[5..];
                        let _ = start_upload_reassembly_step(
                            &mut pending,
                            &global_bytes,
                            global_cap,
                            2,
                            tid,
                            "fuzz.bin".into(),
                            "application/octet-stream".into(),
                            total,
                            [0x11u8; 32],
                        );
                    }
                    1 => {
                        if cursor.len() < 2 {
                            break;
                        }
                        let tid = u64::from(cursor[0] % 4);
                        let chunk_len = (cursor[1] as usize).min(cursor.len() - 2);
                        let chunk = &cursor[2..2 + chunk_len];
                        cursor = &cursor[2 + chunk_len..];
                        let _ = append_upload_chunk_step(&mut pending, tid, chunk);
                    }
                    _ => {
                        if let Some((&id_b, tail2)) = cursor.split_first() {
                            cursor = tail2;
                            pending.remove(&u64::from(id_b % 4));
                        }
                    }
                }
            }
            pending.clear();
            assert_eq!(
                global_bytes.load(Ordering::Acquire),
                0,
                "UploadMemoryLease leaked or underflowed"
            );
        }
    }
});
