use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const TEST_SEED: &str = "4242424242424242424242424242424242424242424242424242424242424242";
static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be after UNIX epoch")
            .as_nanos();
        let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cap87-{label}-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temporary test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_generator(seed: Option<&str>, output_dir: &Path) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_canary-ml-dsa-vector-generator"));
    command.arg(output_dir);
    match seed {
        Some(value) => {
            command.env("ML_DSA_VECTOR_SEED_HEX", value);
        }
        None => {
            command.env_remove("ML_DSA_VECTOR_SEED_HEX");
        }
    }
    command.output().expect("run ML-DSA vector generator")
}

fn assert_no_seed_material(output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
    let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
    for forbidden in ["seed", "secret", "private", "signing", "expanded"] {
        assert!(
            !stdout.contains(forbidden),
            "stdout unexpectedly contains {forbidden:?}: {stdout}"
        );
        assert!(
            !stderr.contains(forbidden),
            "stderr unexpectedly contains {forbidden:?}: {stderr}"
        );
    }
    assert!(!stdout.contains(TEST_SEED));
    assert!(!stderr.contains(TEST_SEED));
}

#[test]
fn rejects_missing_malformed_short_and_long_seeds_without_output() {
    let cases = [
        ("missing", None, "must contain a 64-character"),
        (
            "malformed",
            Some("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            "not valid hexadecimal",
        ),
        (
            "too-short",
            Some("ababababababababababababababababababababababababababababababab"),
            "exactly 32 bytes",
        ),
        (
            "too-long",
            Some("ababababababababababababababababababababababababababababababababab"),
            "exactly 32 bytes",
        ),
    ];

    for (label, seed, expected_error) in cases {
        let temp = TempDir::new(label);
        let output_dir = temp.path().join("corpus");
        let output = run_generator(seed, &output_dir);

        assert!(!output.status.success(), "{label} seed must fail");
        assert!(
            output.stdout.is_empty(),
            "{label} seed must not write output"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected_error),
            "{label}: expected {expected_error:?}, got {stderr:?}"
        );
        assert!(
            !output_dir.exists(),
            "{label} seed created output directory"
        );
    }
}

#[test]
fn fixed_seed_generates_identical_complete_corpora_and_verifies_without_seed() {
    let temp = TempDir::new("deterministic");
    let first_dir = temp.path().join("first");
    let second_dir = temp.path().join("second");

    let first = run_generator(Some(TEST_SEED), &first_dir);
    let second = run_generator(Some(TEST_SEED), &second_dir);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_no_seed_material(&first);
    assert_no_seed_material(&second);

    let expected = [
        ("ml-dsa-44.json", "ML-DSA-44", 1312usize, 2420usize),
        ("ml-dsa-65.json", "ML-DSA-65", 1952usize, 3309usize),
        ("ml-dsa-87.json", "ML-DSA-87", 2592usize, 4627usize),
    ];

    for (filename, algorithm, public_key_bytes, signature_bytes) in expected {
        let first_bytes = fs::read(first_dir.join(filename)).expect("read first corpus");
        let second_bytes = fs::read(second_dir.join(filename)).expect("read second corpus");
        assert_eq!(
            first_bytes, second_bytes,
            "{filename} must be byte-identical"
        );

        let text = String::from_utf8(first_bytes).expect("corpus is UTF-8");
        assert!(
            !text.contains(TEST_SEED),
            "{filename} contains the test seed"
        );
        let lowered = text.to_lowercase();
        for forbidden in ["seed", "secret", "private", "signing", "expanded"] {
            assert!(
                !lowered.contains(forbidden),
                "{filename} contains forbidden field/text {forbidden:?}"
            );
        }

        let corpus: serde_json::Value =
            serde_json::from_str(&text).expect("generated corpus is valid JSON");
        assert_eq!(corpus["schemaVersion"], 1);
        assert_eq!(corpus["algorithm"], algorithm);
        assert_eq!(corpus["parameterSet"], algorithm);
        assert_eq!(corpus["publicKeyBytes"], public_key_bytes);
        assert_eq!(corpus["signatureBytes"], signature_bytes);

        let vectors = corpus["vectors"].as_array().expect("vectors array");
        assert_eq!(vectors.len(), 8);
        let valid = vectors
            .iter()
            .filter(|vector| vector["expectedValid"].as_bool() == Some(true))
            .count();
        assert_eq!(valid, 3);
        assert_eq!(vectors.len() - valid, 5);

        for vector in vectors {
            assert_eq!(
                vector["publicKeyHex"].as_str().unwrap().len() / 2,
                public_key_bytes
            );
            assert_eq!(
                vector["signatureHex"].as_str().unwrap().len() / 2,
                signature_bytes
            );
        }
    }

    let verifier = Command::new(env!("CARGO_BIN_EXE_verify"))
        .arg(&first_dir)
        .env_remove("ML_DSA_VECTOR_SEED_HEX")
        .output()
        .expect("run independent verifier");
    assert!(
        verifier.status.success(),
        "verifier failed: {}",
        String::from_utf8_lossy(&verifier.stderr)
    );
    let verifier_stdout = String::from_utf8_lossy(&verifier.stdout);
    assert!(verifier_stdout.contains("independently verified 24"));
    assert!(!verifier_stdout.contains(TEST_SEED));
    assert!(!String::from_utf8_lossy(&verifier.stderr).contains(TEST_SEED));
    assert!(!verifier_stdout.contains("ML_DSA_VECTOR_SEED_HEX"));
}

#[test]
fn parameter_set_write_failure_returns_nonzero_and_reports_partial_output() {
    let temp = TempDir::new("partial-write");
    let output_dir = temp.path().join("corpus");
    fs::create_dir_all(output_dir.join("ml-dsa-65.json"))
        .expect("create obstruction for second parameter set");

    let output = run_generator(Some(TEST_SEED), &output_dir);
    assert!(
        !output.status.success(),
        "write failure must return nonzero"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("wrote"),
        "expected first corpus write: {stdout}"
    );
    assert!(
        stderr.contains("cannot write"),
        "expected explicit write error: {stderr}"
    );
    assert!(output_dir.join("ml-dsa-44.json").is_file());
    assert!(output_dir.join("ml-dsa-65.json").is_dir());
    assert!(!output_dir.join("ml-dsa-87.json").exists());
    assert!(!stderr.contains(TEST_SEED));
}
