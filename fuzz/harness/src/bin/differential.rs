//! The differential leg's Rust half.
//!
//! ```text
//! differential generate <fixtures-dir> <seed> <count> <inputs-file>
//! differential verdicts <inputs-file> <verdicts-file>
//! differential replay   <fixtures-dir> <seed> <count>
//! ```
//!
//! `generate` draws `count` inputs from the toy subject's corpus (every vector and profile vector
//! of the run, each as its document kind) by [`mutate`], deterministically from `seed`, and writes
//! one input per line: the kind, a tab, the document's bytes in hex. The corpus documents
//! themselves come first. `verdicts` writes, for each input line, the input, then this host's
//! verdict under each claim (none, canonical-bytes, integer-only, both): `ok:<sha-256 of the bytes
//! it re-encodes to>` or `reject:<class>`. The reference's half writes the same file from the same
//! inputs, and the two are compared line by line: accept/reject must agree on every input.
//! `replay` runs the fuzz targets' properties ([`decode`], [`gate`]) over the same inputs, which
//! is what the stable toolchain can run of the fuzzing leg.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use fuaran_core::json::{JVal, parse};
use fuaran_program_fuzz_harness::{CLAIMS, Rng, decode, gate, mutate, verdict};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn field<'v>(v: &'v JVal, name: &str) -> Option<&'v str> {
    match v.field(name) {
        Some(JVal::Str(s)) => Some(s),
        _ => None,
    }
}

/// The corpus documents of the toy subject's run, with their kinds.
fn seeds(fixtures: &Path) -> Vec<(String, String)> {
    let manifest = parse(&fs::read_to_string(fixtures.join("manifest.json")).expect("manifest"))
        .expect("the manifest parses");
    let free = ["invocation", "logic-tree-ref"];
    let mut out = Vec::new();
    for list in ["vectors", "profileVectors"] {
        let Some(JVal::Arr(vectors)) = manifest.field(list) else {
            panic!("the manifest carries no {list}");
        };
        for v in vectors {
            let kind = field(v, "document").expect("a document kind");
            let toy = field(v, "subject") == Some("toy");
            if toy || (field(v, "subject").is_none() && free.contains(&kind)) {
                let file = fixtures.join(field(v, "file").expect("a file"));
                out.push((
                    kind.to_string(),
                    fs::read_to_string(file).expect("a fixture"),
                ));
            }
        }
    }
    out
}

fn inputs(fixtures: &Path, seed: u64, count: usize) -> Vec<(String, String)> {
    let seeds = seeds(fixtures);
    let texts: Vec<String> = seeds.iter().map(|(_, t)| t.clone()).collect();
    let mut rng = Rng::new(seed);
    let mut out = seeds.clone();
    while out.len() < seeds.len() + count {
        let (kind, base) = &seeds[rng.below(seeds.len())];
        // Mutations stack, so an input drifts further from the corpus than one edit.
        let mut text = mutate(&mut rng, base, &texts);
        for _ in 0..rng.below(3) {
            text = mutate(&mut rng, &text, &texts);
        }
        out.push((kind.clone(), text));
    }
    out
}

fn read_inputs(path: &str) -> Vec<(String, Vec<u8>)> {
    fs::read_to_string(path)
        .expect("the inputs file")
        .lines()
        .map(|line| {
            let (kind, data) = line.split_once('\t').expect("kind<TAB>hex");
            (kind.to_string(), unhex(data))
        })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("generate") if args.len() == 6 => {
            let all = inputs(
                Path::new(&args[2]),
                args[3].parse().expect("seed"),
                args[4].parse().expect("count"),
            );
            let mut out = String::new();
            for (kind, text) in &all {
                let _ = writeln!(out, "{kind}\t{}", hex(text.as_bytes()));
            }
            fs::write(&args[5], out).expect("write the inputs");
            println!("generated {} inputs", all.len());
        }
        Some("verdicts") if args.len() == 4 => {
            let mut out = String::new();
            let all = read_inputs(&args[2]);
            for (kind, bytes) in &all {
                let _ = write!(out, "{kind}\t{}", hex(bytes));
                // A text that is not UTF-8 is no JSON text, whatever the claim.
                let text = std::str::from_utf8(bytes).ok();
                for (_, claim) in CLAIMS {
                    let v = match text.map(|t| verdict(kind, t, claim)) {
                        Some(Ok(bytes)) => {
                            format!("ok:{}", fuaran_core::sha256::sha256_hex(&bytes))
                        }
                        Some(Err(class)) => format!("reject:{class}"),
                        None => "reject:malformed-json".to_string(),
                    };
                    let _ = write!(out, "\t{v}");
                }
                out.push('\n');
            }
            fs::write(&args[3], out).expect("write the verdicts");
            println!("{} verdicts", all.len());
        }
        Some("replay") if args.len() == 5 => {
            let all = inputs(
                Path::new(&args[2]),
                args[3].parse().expect("seed"),
                args[4].parse().expect("count"),
            );
            for (kind, text) in &all {
                decode(kind, text);
                gate(text);
            }
            println!(
                "replayed the decode and gate properties over {} inputs",
                all.len()
            );
        }
        _ => {
            eprintln!(
                "usage: differential generate <fixtures-dir> <seed> <count> <inputs-file>\n       \
                 differential verdicts <inputs-file> <verdicts-file>\n       \
                 differential replay <fixtures-dir> <seed> <count>"
            );
            std::process::exit(2);
        }
    }
}
