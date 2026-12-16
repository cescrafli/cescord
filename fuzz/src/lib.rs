#[cfg(not(windows))]
pub use libfuzzer_sys::fuzz_target;

#[cfg(windows)]
#[macro_export]
macro_rules! fuzz_target {
    ($cb:expr $(,)?) => {
        fn main() {
            $crate::run_standalone_fuzzer(file!(), $cb);
        }
    };
}

#[cfg(windows)]
struct Prng {
    state: u64,
}

#[cfg(windows)]
impl Prng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

#[cfg(windows)]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(windows)]
fn default_seeds() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        vec![0x00],
        vec![0xFF],
        vec![0x00; 16],
        vec![0xFF; 32],
        0u32.to_le_bytes().to_vec(),
        1u32.to_le_bytes().to_vec(),
        16_384u32.to_le_bytes().to_vec(),
        16_385u32.to_le_bytes().to_vec(),
        (9 * 1024 * 1024u32).to_le_bytes().to_vec(),
        u32::MAX.to_le_bytes().to_vec(),
        // Sample rates (invalid 0, invalid 1 OOM trigger, valid 24k/48k, u32::MAX) + ADPCM bytes
        vec![
            0, 0, 0, 1, 0, 0, 0, 0xC0, 0x5D, 0, 0, 0xAA, 0x55, 0x12, 0x34,
        ],
        vec![
            0xFF, 0x7F, 88, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0xBB, 0, 0, 0x7F, 0x80,
        ],
        b"@user@domain.com \\*escaped\\* **bold** ~~strike~~ `code` ```rust\nfn x(){}\n```"
            .to_vec(),
        "🦆🦀✨ **teks** @hansip #warung".as_bytes().to_vec(),
    ]
}

#[cfg(windows)]
fn mutate_buffer(rng: &mut Prng, buf: &mut Vec<u8>, corpus: &[Vec<u8>]) {
    const INTERESTING_U32: [u32; 10] = [
        0,
        1,
        8_000,
        24_000,
        48_000,
        96_000,
        16_384,
        262_144,
        9 * 1024 * 1024,
        u32::MAX,
    ];
    const MAX_LEN: usize = 24 * 1024;

    let steps = 1 + rng.gen_range(4);
    for _ in 0..steps {
        match rng.gen_range(8) {
            0 if !buf.is_empty() => {
                let idx = rng.gen_range(buf.len());
                let bit = 1u8 << rng.gen_range(8);
                buf[idx] ^= bit;
            }
            1 if !buf.is_empty() => {
                let idx = rng.gen_range(buf.len());
                buf[idx] = rng.next_u8();
            }
            2 if buf.len() >= 4 => {
                let pos = rng.gen_range(buf.len() - 3);
                let val = INTERESTING_U32[rng.gen_range(INTERESTING_U32.len())].to_le_bytes();
                buf[pos..pos + 4].copy_from_slice(&val);
            }
            3 if !buf.is_empty() => {
                let idx = rng.gen_range(buf.len());
                let delta = (rng.gen_range(33) as i16) - 16;
                buf[idx] = buf[idx].wrapping_add(delta as i8 as u8);
            }
            4 if buf.len() > 1 => {
                let start = rng.gen_range(buf.len());
                let max_del = (buf.len() - start).min(64);
                let len = 1 + rng.gen_range(max_del);
                buf.drain(start..start + len);
            }
            5 if buf.len() < MAX_LEN => {
                let insert_len = 1 + rng.gen_range((MAX_LEN - buf.len()).min(64));
                let pos = rng.gen_range(buf.len() + 1);
                let fill = if rng.gen_range(2) == 0 {
                    rng.next_u8()
                } else {
                    b" *`~@#\\\n"[rng.gen_range(8)]
                };
                buf.splice(pos..pos, std::iter::repeat_n(fill, insert_len));
            }
            6 if !corpus.is_empty() && buf.len() < MAX_LEN => {
                let other = &corpus[rng.gen_range(corpus.len())];
                if !other.is_empty() {
                    let take_from = rng.gen_range(other.len());
                    let take_len = (other.len() - take_from).min(MAX_LEN - buf.len()).min(128);
                    let pos = rng.gen_range(buf.len() + 1);
                    buf.splice(
                        pos..pos,
                        other[take_from..take_from + take_len].iter().copied(),
                    );
                }
            }
            _ => {
                let new_len = rng.gen_range(512);
                buf.clear();
                for _ in 0..new_len {
                    buf.push(rng.next_u8());
                }
            }
        }
    }
}

/// Pure-Rust standalone fuzz driver for Windows targets where MSVC `libfuzzer-sys` C++ pragmas fail.
#[cfg(windows)]
pub fn run_standalone_fuzzer<F>(source_file: &str, mut cb: F)
where
    F: FnMut(&[u8]),
{
    let target_name = std::path::Path::new(source_file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("fuzz_target");

    let mut runs: usize = std::env::var("CESCORD_FUZZ_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25_000);
    let mut seed: u64 = std::env::var("CESCORD_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0xCAFE_BABE);
            ns ^ u64::from(std::process::id())
        });

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if let Some(rest) = arg.strip_prefix("--runs=")
            && let Ok(parsed) = rest.parse()
        {
            runs = parsed;
        } else if arg == "--runs" && i + 1 < args.len() {
            if let Ok(parsed) = args[i + 1].parse() {
                runs = parsed;
            }
            i += 1;
        } else if let Some(rest) = arg.strip_prefix("--seed=")
            && let Ok(parsed) = rest.parse()
        {
            seed = parsed;
        }
        i += 1;
    }

    let mut corpus = default_seeds();
    let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target_name);
    if let Ok(entries) = std::fs::read_dir(&corpus_dir) {
        for entry in entries.flatten() {
            if entry.path().is_file()
                && let Ok(bytes) = std::fs::read(entry.path())
                && bytes.len() <= 32 * 1024
            {
                corpus.push(bytes);
            }
        }
    }

    let mut rng = Prng::new(seed);
    let mut scratch = Vec::with_capacity(2048);

    // Run every initial seed deterministically first before mutating.
    let initial_count = corpus.len();
    for iter in 0..runs {
        scratch.clear();
        if iter < initial_count {
            scratch.extend_from_slice(&corpus[iter]);
        } else {
            let base = &corpus[rng.gen_range(corpus.len())];
            scratch.extend_from_slice(base);
            mutate_buffer(&mut rng, &mut scratch, &corpus);
            if corpus.len() < 256 && rng.gen_range(64) == 0 && !scratch.is_empty() {
                corpus.push(scratch.clone());
            } else if corpus.len() >= 256 && rng.gen_range(512) == 0 && !scratch.is_empty() {
                let slot = rng.gen_range(corpus.len());
                corpus[slot] = scratch.clone();
            }
        }

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(&scratch)));
        if res.is_err() {
            let art_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("artifacts")
                .join(target_name);
            let _ = std::fs::create_dir_all(&art_dir);
            let art_path = art_dir.join(format!("crash-{:016x}.bin", fnv1a_64(&scratch)));
            let _ = std::fs::write(&art_path, &scratch);
            eprintln!(
                "[fuzz/{target_name}] PANIC on iter={iter} (seed={seed}, len={}), artifact={}",
                scratch.len(),
                art_path.display()
            );
            std::process::exit(1);
        }
    }

    println!("[fuzz/{target_name}] OK: {runs} runs passed without panic (seed={seed})");
}
