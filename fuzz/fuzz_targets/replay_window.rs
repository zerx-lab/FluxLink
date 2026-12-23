#![no_main]
//! Both 64-entry replay windows against a model that remembers every accepted number.
//!
//! Input: a four-byte start, then steps. An even byte moves by a small signed amount and an
//! odd byte is followed by four bytes for an absolute jump.

use fluxlink_fuzz::WindowModel;
use fluxlink_proto::wire::ProbeReplayWindow;
use fluxlink_relay::{RelayError, SeqReplayWindow};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((start, mut steps)) = data.split_first_chunk::<4>() else {
        return;
    };
    let mut number = u32::from_be_bytes(*start);
    let mut relay = SeqReplayWindow::new();
    let mut probe = ProbeReplayWindow::new();
    let mut model = WindowModel::default();
    loop {
        let fresh = model.accept(number);
        let expected = if fresh {
            Ok(())
        } else {
            Err(RelayError::ReplayedSequence { seq: number })
        };
        assert_eq!(relay.check_and_accept(number), expected);
        assert_eq!(probe.check_and_accept(number), fresh);
        // Whatever the first answer was, the same number is a replay now.
        assert!(relay.check_and_accept(number).is_err());
        assert!(!probe.check_and_accept(number));

        let Some((&step, rest)) = steps.split_first() else {
            return;
        };
        steps = rest;
        if step % 2 == 0 {
            number = number.saturating_add_signed(i32::from(step.cast_signed()));
        } else if let Some((jump, rest)) = steps.split_first_chunk::<4>() {
            number = u32::from_be_bytes(*jump);
            steps = rest;
        }
    }
});
