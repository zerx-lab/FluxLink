//! Signed notes, checkpoints, cosignatures and the monotonic log state.

use std::fmt::Write;
use std::num::{NonZeroU32, NonZeroUsize};

use ed25519_dalek::{Signature, Signer, SigningKey};
use fluxlink_proto::ProtoError;
use fluxlink_proto::control::{ContentId, HttpValidator, ResourceKey};
use fluxlink_proto::ticket::ContentBinding;
use fluxlink_proto::transparency::{
    Checkpoint, EMPTY_ROOT, LogProof, LogState, MAX_NOTE_LEN, MAX_NOTE_SIGNATURES,
    MIN_COMMITMENT_SALT_LEN, MappingCommitment, NoteKey, SignatureType, SignedNote, TileProof,
    TransparencyError, TreeHash, TreeHead, TrustPolicy, leaf_hash, node_hash,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ORIGIN: &str = "log.example/mappings";
const NOW: i64 = 1_800_000_000;
const MAX_AGE: u32 = 300;
const SKEW: u32 = 30;

/// A checkpoint that Sigstore's Rekor v2 log served on 2026-12-23, with its real witnesses.
const REKOR: &str = "\
log2025-1.rekor.sigstore.dev
374144750
IrSykUsV1k9nd4ewjjO6Bu7LJ4pUOJDLkjPBXFUPagU=

\u{2014} log2025-1.rekor.sigstore.dev zxGZFdkg0ju6MTMR74oUIz/R1j6Kqkgzq1NFdfsVrRmZoAXQFgvAyFj+OpEy0g9y+g+r3Rfc8cO+34cPAX2uEGMeQwU=
\u{2014} witness.navigli.sunlight.geomys.org o+AP4gAAAABrK0kUVEzINzEQZYblzn3CfbsjVpiZg0QlFhVHgHUdm+tSyRpp/Wbf3it+/Vret5GdT9lshadVNScAiKSnhHnTsCnwBg==
\u{2014} witness.stagemole.eu Z/euoAAAAABrK0kUYk6DMfPKRDoRkhH7nulECyzJQ3P7LlxAZa/00fGMe3hRmRYTh47365kerRRtHgtENvMU4dGPyZT30RAD2VNuAg==
\u{2014} staging.witness.transparency.goog/ring-any-bells LhqNyQAAAABrK0kUo/3bTq1JxRty6eNM6mMutuThSiANX77P22OvbEjCsKUVWR11BNm8EPyrnEdEShB0acwCkXXfAhp/zlS4zmT/Ag==
\u{2014} krabbel.ct.ipng.ch SxDb2AAAAABrK0kUQfvOFpGQHqhK541GEg8mXdAQwTOzOA+0gq3+MjbIZAjhKBNArMUE7X6E11w+Vsf+59lMrkEpaPLJJn9qJMpXBg==
";
/// Cosignature time of all witnesses above.
const REKOR_TIME: i64 = 1_797_998_868;
/// From the Sigstore trusted root.
const REKOR_LOG: &str =
    "log2025-1.rekor.sigstore.dev+cf119915+AbfK5adZJxsI323FwGD2AJJ9F4i89cfDuLdGJBIYntuO";
/// From the operators' own pages.
const REKOR_WITNESSES: [&str; 3] = [
    "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G",
    "witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv",
    "staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL",
];

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in bytes.chunks(3) {
        let byte = |at: usize| u32::from(group.get(at).copied().unwrap_or(0));
        let bits = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for position in 0..4usize {
            let symbol = usize::try_from((bits >> (18 - 6 * position)) & 63)
                .ok()
                .and_then(|index| ALPHABET.get(index))
                .copied()
                .unwrap_or(b'=');
            out.push(if position <= group.len() {
                char::from(symbol)
            } else {
                '='
            });
        }
    }
    out
}

struct TestKey {
    signer: SigningKey,
    note: NoteKey,
}

impl TestKey {
    fn new(name: &str, kind: SignatureType, seed: u8) -> Result<Self, TransparencyError> {
        let signer = SigningKey::from_bytes(&[seed; 32]);
        let note = NoteKey::new(name, kind, signer.verifying_key())?;
        Ok(Self { signer, note })
    }

    fn line(&self, payload: &[u8]) -> String {
        let blob = [self.note.key_id().as_slice(), payload].concat();
        format!("\u{2014} {} {}\n", self.note.name(), base64(&blob))
    }

    fn sign(&self, text: &str) -> String {
        self.line(&self.signer.sign(text.as_bytes()).to_bytes())
    }

    fn cosign(&self, text: &str, time: i64) -> Result<String, std::num::TryFromIntError> {
        let message = format!("cosignature/v1\ntime {time}\n{text}");
        let signature = self.signer.sign(message.as_bytes()).to_bytes();
        let time = u64::try_from(time)?.to_be_bytes();
        Ok(self.line(&[time.as_slice(), &signature].concat()))
    }
}

/// One log and three witnesses, of which two must be fresh.
struct World {
    log: TestKey,
    witnesses: [TestKey; 3],
    policy: TrustPolicy,
    leaves: Vec<TreeHash>,
}

impl World {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let log = TestKey::new(ORIGIN, SignatureType::Ed25519, 1)?;
        let witness = |name, seed| TestKey::new(name, SignatureType::CosignatureV1, seed);
        let witnesses = [
            witness("w1.example", 2)?,
            witness("w2.example", 3)?,
            witness("w3.example", 4)?,
        ];
        let policy = policy(
            &log,
            witnesses.iter().map(|key| key.note.clone()).collect(),
            2,
        )?;
        Ok(Self {
            log,
            witnesses,
            policy,
            leaves: (0..40u8).map(|n| leaf_hash(&[n])).collect(),
        })
    }

    fn head(&self, size: usize) -> Result<TreeHead, Box<dyn std::error::Error>> {
        let leaves = self.leaves.get(..size).ok_or("size")?;
        Ok(TreeHead::new(u64::try_from(size)?, root(leaves))?)
    }

    /// A checkpoint that the first two witnesses cosigned at `NOW`.
    fn checkpoint(&self, head: TreeHead) -> Result<String, Box<dyn std::error::Error>> {
        self.cosigned(head, &[NOW, NOW])
    }

    fn cosigned(
        &self,
        head: TreeHead,
        times: &[i64],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let text = text(head);
        let mut note = format!("{text}\n{}", self.log.sign(&text));
        for (witness, time) in self.witnesses.iter().zip(times) {
            note.push_str(&witness.cosign(&text, *time)?);
        }
        Ok(note)
    }

    fn consistency(
        &self,
        old: usize,
        new: usize,
    ) -> Result<Vec<TreeHash>, Box<dyn std::error::Error>> {
        let tile = self.leaves.get(..new).ok_or("size")?.as_flattened();
        let plan = TileProof::consistency(u64::try_from(old)?, u64::try_from(new)?)?;
        Ok(plan.resolve(|_| Some(tile))?)
    }

    /// State at size 7.
    fn state(&self) -> Result<LogState, Box<dyn std::error::Error>> {
        let mut state = LogState::new(ORIGIN)?;
        let head = self.head(7)?;
        state.accept(&self.policy, self.checkpoint(head)?.as_bytes(), &[], NOW)?;
        Ok(state)
    }

    /// Offers `note` as the successor of size 7 and returns the error. State must not change.
    fn refused(
        &self,
        note: &str,
        proof: &[TreeHash],
    ) -> Result<TransparencyError, Box<dyn std::error::Error>> {
        let mut state = self.state()?;
        let before = state.encode();
        let error = state
            .accept(&self.policy, note.as_bytes(), proof, NOW)
            .err()
            .ok_or("accepted")?;
        assert_eq!(state.encode(), before);
        Ok(error)
    }
}

fn policy(
    log: &TestKey,
    witnesses: Vec<NoteKey>,
    threshold: usize,
) -> Result<TrustPolicy, Box<dyn std::error::Error>> {
    Ok(TrustPolicy::new(
        log.note.clone(),
        witnesses,
        NonZeroUsize::new(threshold).ok_or("threshold")?,
        NonZeroU32::new(MAX_AGE).ok_or("age")?,
        SKEW,
    )?)
}

fn text(head: TreeHead) -> String {
    format!("{ORIGIN}\n{}\n{}\n", head.size(), base64(head.root()))
}

fn root(leaves: &[TreeHash]) -> TreeHash {
    match leaves {
        [] => EMPTY_ROOT,
        [leaf] => *leaf,
        _ => {
            let split = leaves.len().div_ceil(2).next_power_of_two();
            let (left, right) = leaves.split_at_checked(split).unwrap_or_default();
            node_hash(&root(left), &root(right))
        }
    }
}

#[test]
fn published_notes_verify() -> TestResult {
    // The C2SP signed-note example, then the golang.org/x/mod/sumdb/note vector.
    for (vkey, signed) in [
        (
            "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k",
            "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n",
        ),
        (
            "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW",
            "If you think cryptography is the answer to your problem,\nthen you don't know what your problem is.\n\n\u{2014} PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n",
        ),
    ] {
        let key = NoteKey::from_vkey(vkey)?;
        let note = SignedNote::parse(signed.as_bytes())?;
        let [line] = note.signatures() else {
            return Err("one signature expected".into());
        };
        assert_eq!((line.name, line.key_id), (key.name(), key.key_id()));
        key.public_key().verify_strict(
            note.text().as_bytes(),
            &Signature::from_slice(&line.signature)?,
        )?;
    }

    // Only the last blank line separates the signatures.
    let quoted = "Ognuno sta solo sul cuor della terra\ntrafitto da un raggio di sole:\n\ned \u{e8} subito sera.\n";
    let signed = format!(
        "{quoted}\n\u{2014} quasimodo.example/salvatore NnugSzTjtVAewIS+Z/iJhUPeFDkO/5QQ2i5ddnGITLlC+EhfLW9oJKONrMouFSQU0xMcXxj99ihAQwaqP3ZekRwNtIc=\n"
    );
    assert_eq!(SignedNote::parse(signed.as_bytes())?.text(), quoted);
    Ok(())
}

#[test]
fn verifier_keys_are_strict() -> TestResult {
    const VKEY: &str = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW";
    for start in 0..VKEY.len() {
        for end in start..=VKEY.len() {
            if end - start < VKEY.len() {
                let part = VKEY.get(start..end).ok_or("range")?;
                assert!(NoteKey::from_vkey(part).is_err(), "{part}");
            }
        }
    }
    for at in 0..VKEY.len() {
        let mut changed = VKEY.as_bytes().to_vec();
        *changed.get_mut(at).ok_or("index")? += 1;
        let changed = String::from_utf8(changed)?;
        assert!(NoteKey::from_vkey(&changed).is_err(), "{changed}");
    }
    assert_eq!(
        NoteKey::from_vkey(&VKEY.replace("c74f20a3", "c74f20a4")),
        Err(TransparencyError::KeyIdMismatch)
    );
    assert_eq!(
        NoteKey::from_vkey(&VKEY.replace("c74f20a3", "C74F20A3")),
        Err(TransparencyError::KeyIdMismatch)
    );
    // Go's vectors with adjusted IDs: an overlong key and an unassigned algorithm.
    assert_eq!(
        NoteKey::from_vkey(
            "PeterNeumann+cc469956+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TWBADKEY=="
        ),
        Err(TransparencyError::InvalidBase64("verifier key"))
    );
    assert_eq!(
        NoteKey::from_vkey("PeterNeumann+173116ae+ZRpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"),
        Err(TransparencyError::InvalidVerifierKey("signature type"))
    );
    let key = SigningKey::from_bytes(&[1; 32]).verifying_key();
    for name in [
        "",
        "a b",
        "a+b",
        "a\u{a0}b",
        "a\u{2003}b",
        "a\nb",
        "a\u{1}b",
    ] {
        assert_eq!(
            NoteKey::new(name, SignatureType::Ed25519, key),
            Err(TransparencyError::InvalidVerifierKey("name"))
        );
    }
    // The identity point accepts forged signatures.
    let mut identity = [0; 32];
    identity[0] = 1;
    assert_eq!(
        NoteKey::new(
            "weak",
            SignatureType::Ed25519,
            ed25519_dalek::VerifyingKey::from_bytes(&identity)?
        ),
        Err(TransparencyError::InvalidVerifierKey("weak public key"))
    );
    Ok(())
}

#[test]
fn real_witnessed_checkpoint_is_accepted_within_its_age() -> TestResult {
    let mut state = LogState::new("log2025-1.rekor.sigstore.dev")?;
    let witnesses = REKOR_WITNESSES
        .iter()
        .map(|vkey| NoteKey::from_vkey(vkey))
        .collect::<Result<Vec<_>, _>>()?;
    let policy = TrustPolicy::new(
        NoteKey::from_vkey(REKOR_LOG)?,
        witnesses,
        NonZeroUsize::new(3).ok_or("threshold")?,
        NonZeroU32::new(MAX_AGE).ok_or("age")?,
        SKEW,
    )?;
    let insufficient = |stale, future| {
        Err(TransparencyError::InsufficientWitnesses {
            required: 3,
            fresh: 0,
            stale,
            future,
        })
    };
    let expires = REKOR_TIME + i64::from(MAX_AGE);
    let starts = REKOR_TIME - i64::from(SKEW);
    let note = REKOR.as_bytes();
    assert_eq!(
        state.accept(&policy, note, &[], expires + 1),
        insufficient(3, 0)
    );
    assert_eq!(
        state.accept(&policy, note, &[], starts - 1),
        insufficient(0, 3)
    );
    assert_eq!(state.head(), TreeHead::EMPTY);
    for now in [starts, REKOR_TIME, expires] {
        assert_eq!(
            state.accept(&policy, note, &[], now)?.size(),
            374_144_750,
            "now {now}"
        );
    }
    Ok(())
}

#[test]
fn state_advances_and_survives_storage() -> TestResult {
    let world = World::new()?;
    let mut state = world.state()?;
    let head = world.head(23)?;
    let proof = world.consistency(7, 23)?;
    let note = world.checkpoint(head)?;
    assert_eq!(
        state.accept(&world.policy, note.as_bytes(), &proof, NOW)?,
        head
    );
    // The same checkpoint again needs no proof.
    state.accept(&world.policy, note.as_bytes(), &[], NOW)?;

    let stored = state.encode();
    let state = LogState::decode(&stored)?;
    assert_eq!((state.origin(), state.head()), (ORIGIN, head));
    let tile = world.leaves.get(..23).ok_or("size")?.as_flattened();
    let path = TileProof::inclusion(11, 23)?.resolve(|_| Some(tile))?;
    state.verify_inclusion(&leaf_hash(&[11]), 11, &path)?;
    assert_eq!(
        state.verify_inclusion(&leaf_hash(&[12]), 11, &path),
        Err(TransparencyError::InvalidInclusionProof)
    );

    let mut pinned = LogState::pinned(ORIGIN, world.head(7)?)?;
    pinned.accept(&world.policy, note.as_bytes(), &proof, NOW)?;
    assert_eq!(pinned, state);
    Ok(())
}

#[test]
fn stored_state_is_canonical() -> TestResult {
    let encoded = World::new()?.state()?.encode();
    for length in 0..encoded.len() {
        assert!(LogState::decode(encoded.get(..length).ok_or("length")?).is_err());
    }
    let trailing = [encoded.as_ref(), &[0]].concat();
    assert_eq!(
        LogState::decode(&trailing),
        Err(ProtoError::TrailingBytes { actual: 1 }.into())
    );
    let mut empty = LogState::new(ORIGIN)?.encode().to_vec();
    assert_eq!(LogState::decode(&empty)?.head(), TreeHead::EMPTY);
    *empty.last_mut().ok_or("root")? ^= 1;
    assert_eq!(
        LogState::decode(&empty),
        Err(TransparencyError::MalformedCheckpoint("empty tree root"))
    );
    for origin in ["", "a b", &"o".repeat(256)] {
        assert_eq!(
            LogState::new(origin),
            Err(TransparencyError::MalformedCheckpoint("origin"))
        );
    }
    Ok(())
}

#[test]
fn rollback_fork_and_bad_history_are_refused() -> TestResult {
    let world = World::new()?;
    assert_eq!(
        world.refused(&world.checkpoint(world.head(6)?)?, &[])?,
        TransparencyError::Rollback {
            last: 7,
            offered: 6
        }
    );
    assert_eq!(
        world.refused(&world.checkpoint(TreeHead::EMPTY)?, &[])?,
        TransparencyError::Rollback {
            last: 7,
            offered: 0
        }
    );
    let forked = TreeHead::new(7, [0xF0; 32])?;
    assert_eq!(
        world.refused(&world.checkpoint(forked)?, &[])?,
        TransparencyError::Fork { size: 7 }
    );

    let grown = world.checkpoint(world.head(23)?)?;
    let proof = world.consistency(7, 23)?;
    let shorter = proof.get(1..).ok_or("proof")?;
    let longer = [proof.as_slice(), &[[0; 32]]].concat();
    let other = world.consistency(6, 23)?;
    for bad in [&[][..], shorter, &longer, &other] {
        assert_eq!(
            world.refused(&grown, bad)?,
            TransparencyError::InvalidConsistencyProof
        );
    }
    // A larger tree that rewrote an old entry has no valid proof.
    let rewritten = world.checkpoint(TreeHead::new(23, [0xF0; 32])?)?;
    assert_eq!(
        world.refused(&rewritten, &proof)?,
        TransparencyError::InvalidConsistencyProof
    );
    // An unchanged tree takes no proof.
    assert_eq!(
        world.refused(&world.checkpoint(world.head(7)?)?, &proof)?,
        TransparencyError::InvalidConsistencyProof
    );
    Ok(())
}

#[test]
fn only_fresh_distinct_witnesses_count() -> TestResult {
    let world = World::new()?;
    let head = world.head(7)?;
    let (expired, early) = (NOW - i64::from(MAX_AGE) - 1, NOW + i64::from(SKEW) + 1);
    for (times, fresh, stale, future) in [
        (&[][..], 0, 0, 0),
        (&[NOW][..], 1, 0, 0),
        (&[NOW, expired][..], 1, 1, 0),
        (&[NOW, early][..], 1, 0, 1),
        (&[expired, early, NOW][..], 1, 1, 1),
        (&[0, i64::MAX][..], 0, 1, 1),
    ] {
        assert_eq!(
            world.refused(&world.cosigned(head, times)?, &[])?,
            TransparencyError::InsufficientWitnesses {
                required: 2,
                fresh,
                stale,
                future,
            }
        );
    }
    // One lagging witness does not block two fresh ones.
    let mut state = world.state()?;
    let note = world.cosigned(head, &[NOW, expired, NOW])?;
    state.accept(&world.policy, note.as_bytes(), &[], NOW)?;
    Ok(())
}

#[test]
fn one_witness_cannot_count_twice() -> TestResult {
    let world = World::new()?;
    let head = world.head(7)?;
    let text = text(head);
    let [first, second, _] = &world.witnesses;

    // The same line, or a second cosignature by the same key.
    for time in [NOW, NOW - 1] {
        let repeated = world.cosigned(head, &[NOW])? + &first.cosign(&text, time)?;
        assert_eq!(
            world.refused(&repeated, &[])?,
            TransparencyError::MalformedCheckpoint("repeated key")
        );
    }

    // During rotation, two keys of one name are still one witness.
    let rotated = TestKey::new("w1.example", SignatureType::CosignatureV1, 9)?;
    let keys = || {
        vec![
            first.note.clone(),
            rotated.note.clone(),
            second.note.clone(),
        ]
    };
    let rotating = policy(&world.log, keys(), 2)?;
    let both = world.cosigned(head, &[NOW])? + &rotated.cosign(&text, NOW)?;
    let mut state = LogState::new(ORIGIN)?;
    assert_eq!(
        state.accept(&rotating, both.as_bytes(), &[], NOW),
        Err(TransparencyError::InsufficientWitnesses {
            required: 2,
            fresh: 1,
            stale: 0,
            future: 0,
        })
    );
    // Its fresh key counts, whatever the age of the other.
    let mixed = world.cosigned(head, &[0, NOW])? + &rotated.cosign(&text, NOW)?;
    state.accept(&rotating, mixed.as_bytes(), &[], NOW)?;

    // The cosigned message omits the name, so the same key under two names is one signature.
    let alias = TestKey::new("alias.example", SignatureType::CosignatureV1, 2)?;
    let refused = |witnesses, threshold| {
        policy(&world.log, witnesses, threshold)
            .err()
            .map(|error| error.to_string())
    };
    let because = |reason| Some(TransparencyError::InvalidPolicy(reason).to_string());
    assert_eq!(
        refused(vec![first.note.clone(), alias.note], 1),
        because("repeated witness key")
    );
    assert_eq!(refused(keys(), 3), because("unreachable threshold"));
    assert_eq!(refused(Vec::new(), 1), because("unreachable threshold"));
    assert_eq!(
        refused(vec![world.log.note.clone()], 1),
        because("witness key type")
    );
    for (name, seed) in [(ORIGIN, 9), ("other.example", 1)] {
        let own = TestKey::new(name, SignatureType::CosignatureV1, seed)?;
        assert_eq!(
            refused(vec![own.note], 1),
            because("log as its own witness")
        );
    }
    Ok(())
}

#[test]
fn unpinned_or_damaged_signatures_are_refused() -> TestResult {
    let world = World::new()?;
    let head = world.head(7)?;
    let text = text(head);
    let good = world.checkpoint(head)?;
    let with_log_line = |line: String| good.replacen(&world.log.sign(&text), &line, 1);

    // The right name with another key's ID is an unknown key, not a bad signature.
    let other = TestKey::new(ORIGIN, SignatureType::Ed25519, 77)?;
    assert_eq!(
        world.refused(&with_log_line(other.sign(&text)), &[])?,
        TransparencyError::MissingLogSignature
    );
    // The right ID under another name is unknown too.
    let renamed = world
        .log
        .sign(&text)
        .replacen(ORIGIN, "log.example/other", 1);
    assert_eq!(
        world.refused(&with_log_line(renamed), &[])?,
        TransparencyError::MissingLogSignature
    );
    // The right name and ID over other bytes, or with a wrong length.
    let invalid = |name: &str| TransparencyError::InvalidSignature {
        name: name.to_owned(),
    };
    for payload in [&[7; 64][..], &[7; 63], &[7; 65], &[7]] {
        assert_eq!(
            world.refused(&with_log_line(world.log.line(payload)), &[])?,
            invalid(ORIGIN)
        );
    }
    // A bad line for a pinned witness spoils the note, even above the threshold.
    let [_, _, third] = &world.witnesses;
    let other_size = third.cosign(&text.replacen('7', "8", 1), NOW)?;
    for line in [
        other_size,
        third.line(&[7; 72]),
        third.line(&[7; 7]),
        third.sign(&text),
    ] {
        assert_eq!(
            world.refused(&format!("{good}{line}"), &[])?,
            invalid("w3.example")
        );
    }

    let foreign = good.replacen(ORIGIN, "log.example/other", 1);
    assert_eq!(
        world.refused(&foreign, &[])?,
        TransparencyError::OriginMismatch
    );
    let mut elsewhere = LogState::new("log.example/other")?;
    assert_eq!(
        elsewhere.accept(&world.policy, good.as_bytes(), &[], NOW),
        Err(TransparencyError::OriginMismatch)
    );
    Ok(())
}

#[test]
fn unknown_signatures_are_ignored() -> TestResult {
    let world = World::new()?;
    let mut state = world.state()?;
    let mut note = world.checkpoint(world.head(7)?)?;
    // ML-DSA-44 cosignatures from unknown keys, up to the 16 lines every verifier must accept.
    let blob = base64(&[0x5C; 4 + 8 + 2420]);
    for n in 0..13 {
        writeln!(note, "\u{2014} pq{n}.example {blob}")?;
    }
    state.accept(&world.policy, note.as_bytes(), &[], NOW)?;
    Ok(())
}

#[test]
fn extension_lines_are_authenticated() -> TestResult {
    let world = World::new()?;
    let text = text(world.head(7)?) + "first extension\nsecond\n";
    let [first, second, _] = &world.witnesses;
    let note = [
        text.as_str(),
        "\n",
        &world.log.sign(&text),
        &first.cosign(&text, NOW)?,
        &second.cosign(&text, NOW)?,
    ]
    .concat();
    let checkpoint = Checkpoint::parse(note.as_bytes())?;
    assert!(checkpoint.extensions().eq(["first extension", "second"]));
    world
        .state()?
        .accept(&world.policy, note.as_bytes(), &[], NOW)?;
    assert_eq!(
        world.refused(&note.replacen("second\n", "", 1), &[])?,
        TransparencyError::InvalidSignature {
            name: ORIGIN.to_owned()
        }
    );
    Ok(())
}

#[test]
fn every_single_bit_change_is_refused() -> TestResult {
    let world = World::new()?;
    let note = world.checkpoint(world.head(7)?)?.into_bytes();
    let mut state = LogState::new(ORIGIN)?;
    for at in 0..note.len() {
        for bit in 0..8 {
            let mut damaged = note.clone();
            *damaged.get_mut(at).ok_or("index")? ^= 1 << bit;
            assert!(
                state.accept(&world.policy, &damaged, &[], NOW).is_err(),
                "byte {at} bit {bit}"
            );
        }
        assert!(
            state
                .accept(&world.policy, note.get(..at).ok_or("index")?, &[], NOW)
                .is_err(),
            "cut at {at}"
        );
    }
    assert_eq!(state.head(), TreeHead::EMPTY);
    state.accept(&world.policy, &note, &[], NOW)?;
    Ok(())
}

#[test]
fn malformed_notes_are_refused() -> TestResult {
    let line = "\u{2014} a.example AAAAAAA=\n";
    let ok = format!("text\n\n{line}");
    assert_eq!(SignedNote::parse(ok.as_bytes())?.signatures().len(), 1);
    let malformed = TransparencyError::MalformedNote;
    for (note, error) in [
        (String::new(), malformed("no signature block")),
        (line.to_owned(), malformed("no signature block")),
        (format!("text\n{line}"), malformed("no signature block")),
        ("text\n\n".to_owned(), malformed("unterminated signature")),
        (
            ok.trim_end().to_owned(),
            malformed("unterminated signature"),
        ),
        (format!("{ok}\n"), malformed("unterminated signature")),
        (format!("text\r\n\n{line}"), malformed("control character")),
        (format!("te\txt\n\n{line}"), malformed("control character")),
        (ok.replace('\u{2014}', "-"), malformed("signature line")),
        (ok.replace("a.example ", ""), malformed("signature line")),
        (ok.replace("a.example", ""), malformed("key name")),
        (ok.replace("a.example", "a+b"), malformed("key name")),
        (ok.replace("a.example", "a\u{a0}b"), malformed("key name")),
        (
            ok.replace("AAAAAAA=", "AAAAAA=="),
            malformed("short signature"),
        ),
        (ok.replace("AAAAAAA=", "AAAA"), malformed("short signature")),
        (ok.replace("AAAAAAA=", ""), malformed("short signature")),
        (
            format!("text\n\n{}", line.repeat(MAX_NOTE_SIGNATURES + 1)),
            malformed("too many signatures"),
        ),
    ] {
        assert_eq!(SignedNote::parse(note.as_bytes()), Err(error), "{note:?}");
    }
    // Trailing bits, missing, early and excess padding, foreign alphabets and spaces.
    for bad in [
        "AAAAAAB=",
        "AAAAAB==",
        "AAAAAAA",
        "AAAAA===",
        "AAA=AAAA",
        "AAAAAAA=AAAA",
        "====",
        "AAAAAA-_",
        "AAAA AAA",
        "AAAAAAA= ",
    ] {
        assert_eq!(
            SignedNote::parse(ok.replace("AAAAAAA=", bad).as_bytes()),
            Err(TransparencyError::InvalidBase64("signature line")),
            "{bad}"
        );
    }
    assert_eq!(SignedNote::parse(b"\xFF\n\n"), Err(malformed("not UTF-8")));
    assert_eq!(
        SignedNote::parse(&vec![b'a'; MAX_NOTE_LEN + 1]),
        Err(TransparencyError::TooLarge {
            field: "signed note",
            max: MAX_NOTE_LEN,
            actual: MAX_NOTE_LEN + 1,
        })
    );
    Ok(())
}

#[test]
fn malformed_checkpoints_are_refused() -> TestResult {
    const ROOT: &str = "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=";
    // The tlog-checkpoint example.
    let signature = "\n\u{2014} example.com/behind-the-sofa Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=\n";
    let example = format!("example.com/behind-the-sofa\n20852163\n{ROOT}\n{signature}");
    let parsed = Checkpoint::parse(example.as_bytes())?;
    assert_eq!(parsed.origin(), "example.com/behind-the-sofa");
    assert_eq!(parsed.head().size(), 20_852_163);
    assert_eq!(base64(parsed.head().root()), ROOT);
    assert_eq!(parsed.extensions().count(), 0);

    let largest = example.replace("20852163", "18446744073709551615");
    assert_eq!(
        Checkpoint::parse(largest.as_bytes())?.head().size(),
        u64::MAX
    );
    let malformed = TransparencyError::MalformedCheckpoint;
    for size in ["18446744073709551616", "99999999999999999999999999"] {
        assert_eq!(
            Checkpoint::parse(example.replace("20852163", size).as_bytes()),
            Err(TransparencyError::IntegerOverflow("tree size"))
        );
    }
    for size in [
        "",
        "00",
        "020852163",
        "+1",
        "-1",
        " 1",
        "1 ",
        "0x10",
        "1e3",
        "\u{661}",
    ] {
        assert_eq!(
            Checkpoint::parse(example.replace("20852163", size).as_bytes()),
            Err(malformed("tree size")),
            "{size:?}"
        );
    }
    for root in [
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2J=",
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I",
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxqw==",
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2JJ",
        "AAAA",
    ] {
        assert_eq!(
            Checkpoint::parse(example.replace(ROOT, root).as_bytes()),
            Err(TransparencyError::InvalidBase64("root hash")),
            "{root}"
        );
    }
    let long = "o".repeat(256);
    for origin in ["", "go.sum database tree", "a+b", &long] {
        let text = example.replacen("example.com/behind-the-sofa", origin, 1);
        assert_eq!(
            Checkpoint::parse(text.as_bytes()),
            Err(malformed("origin")),
            "{origin:?}"
        );
    }
    for (text, field) in [
        ("origin.example\n".to_owned(), "tree size"),
        ("origin.example\n1\n".to_owned(), "root hash"),
        (format!("origin.example\n1\n{ROOT}\n\n"), "extension line"),
        (
            format!("origin.example\n1\n{ROOT}\na\n\nb\n"),
            "extension line",
        ),
        (format!("origin.example\n0\n{ROOT}\n"), "empty tree root"),
    ] {
        assert_eq!(
            Checkpoint::parse(format!("{text}{signature}").as_bytes()),
            Err(malformed(field)),
            "{text:?}"
        );
    }
    Ok(())
}

#[test]
fn log_proof_carries_a_verifiable_entry() -> TestResult {
    let world = World::new()?;
    let checkpoint = world.checkpoint(world.head(7)?)?;
    let tile = world.leaves.get(..7).ok_or("size")?.as_flattened();
    let path = TileProof::inclusion(4, 7)?.resolve(|_| Some(tile))?;
    let lines: String = path.iter().map(|hash| base64(hash) + "\n").collect();
    let file = format!("c2sp.org/tlog-proof@v1\nextra AAEC\nindex 4\n{lines}\n{checkpoint}");
    let proof = LogProof::parse(file.as_bytes())?;
    assert_eq!(proof.extra, Some(vec![0, 1, 2]));
    let mut state = LogState::new(ORIGIN)?;
    state.accept(&world.policy, proof.checkpoint, &[], NOW)?;
    state.verify_inclusion(&leaf_hash(&[4]), proof.index, &proof.hashes)?;

    let bare = LogProof::parse(b"c2sp.org/tlog-proof@v1\nindex 0\n\nrest")?;
    assert_eq!((bare.extra, bare.index), (None, 0));
    assert_eq!((bare.hashes, bare.checkpoint), (Vec::new(), &b"rest"[..]));

    let malformed = TransparencyError::MalformedProof;
    let hash_line = base64(&[1; 32]) + "\n";
    for (file, error) in [
        (String::new(), malformed("truncated")),
        (file.replace("@v1", "@v2"), malformed("header")),
        (file.replace("index 4", "index 04"), malformed("leaf index")),
        (file.replace("index 4", "4"), malformed("leaf index")),
        (
            file.replace("index 4", "index 18446744073709551616"),
            TransparencyError::IntegerOverflow("leaf index"),
        ),
        (
            file.replace("AAEC", "AAE"),
            TransparencyError::InvalidBase64("extra data"),
        ),
        (
            format!("c2sp.org/tlog-proof@v1\nindex 0\n{hash_line}"),
            malformed("truncated"),
        ),
        (
            "c2sp.org/tlog-proof@v1\nindex 0\nAAAA\n\n".to_owned(),
            TransparencyError::InvalidBase64("proof hash"),
        ),
        (
            format!(
                "c2sp.org/tlog-proof@v1\nindex 0\n{}\n",
                hash_line.repeat(65)
            ),
            malformed("too many hashes"),
        ),
    ] {
        assert_eq!(LogProof::parse(file.as_bytes()), Err(error));
    }
    Ok(())
}

#[test]
fn mapping_commitment_is_salted_and_unambiguous() -> TestResult {
    let salt: Vec<u8> = (0..32).collect();
    let resource = ResourceKey::HttpUrl {
        normalized_url: "https://example.com/a.iso".to_owned(),
        total_bytes: 4096,
        validator: HttpValidator::Both {
            etag: "\"v1\"".to_owned(),
            last_modified: "Tue, 01 Dec 2026 00:00:00 GMT".to_owned(),
        },
    };
    let binding = ContentBinding {
        content_id: ContentId {
            blake3_root_hash: [4; 32],
            total_bytes: 4096,
        },
        mapping_id: [9; 16],
    };
    let commitment = MappingCommitment::new(&salt, &resource, binding)?;
    // Computed independently from the documented field order. Log entries depend on it.
    assert_eq!(
        base64(commitment.as_bytes()),
        "oRj1AG9A9IWtUi3D+2qV9KAndwb+VB1lpWpnbvQEY00="
    );
    assert_eq!(
        base64(&commitment.leaf_hash()),
        "2wW4ObRr1rpu2jiyAzGg3/2U2zXWoOIMgL/V1nYebHk="
    );

    let short = salt.get(1..).ok_or("salt")?;
    assert_eq!(
        MappingCommitment::new(short, &resource, binding),
        Err(TransparencyError::SaltTooShort {
            min: MIN_COMMITMENT_SALT_LEN,
            actual: 31,
        })
    );

    let other_mapping = ContentBinding {
        mapping_id: [10; 16],
        ..binding
    };
    let custom = |namespace: &str, key: &str| ResourceKey::Custom {
        namespace: namespace.to_owned(),
        key: key.to_owned(),
        total_bytes: 1,
    };
    let mut distinct = vec![
        commitment,
        MappingCommitment::new(&[1; 32], &resource, binding)?,
        MappingCommitment::new(&[1; 33], &resource, binding)?,
        MappingCommitment::new(&salt, &resource, other_mapping)?,
        // Field boundaries matter, not only the joined bytes.
        MappingCommitment::new(&salt, &custom("ab", "c"), binding)?,
        MappingCommitment::new(&salt, &custom("a", "bc"), binding)?,
    ];
    let total = distinct.len();
    distinct.sort_unstable_by_key(|commitment| *commitment.as_bytes());
    distinct.dedup();
    assert_eq!(distinct.len(), total);
    Ok(())
}
