//! Observe initialized allocations made by the real door's phrase and transport-error paths.
//!
//! The observer is the SDK boundary's `Watch` (AGREED Q24): each production owner the door builds
//! names its block through [`observe`], and the block's initialized prefix is read as it is freed.

use std::cell::Cell;

use busbar_contract::abi::sdk::conn::ConnFailure;
use busbar_contract::abi::sdk::exchange::ExchangeResponse;

use crate::door::{read_head, transport_failure, Live};

type ReplyReader = fn(u16, Option<&str>, &[u8]) -> Result<serde_json::Value, String>;

#[path = "support/custody.rs"]
pub(super) mod custody;

// Not ported (it needs an SDK row; see the file): the failed response reader's case.
#[path = "owner_custody_builder_tests.rs"]
mod builder;

thread_local! {
    static OBSERVING: Cell<bool> = const { Cell::new(false) };
    /// The owners registered in the current scope, and the last one's length.
    static REGISTERED: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// Called only after an actual production owner has initialized its complete String.
pub(crate) fn observe(bytes: &[u8]) {
    if OBSERVING.with(Cell::get) {
        REGISTERED.with(|seen| seen.set((seen.get().0 + 1, bytes.len())));
        custody::ALLOCATOR.block(bytes.as_ptr(), bytes.len());
    }
}

struct Observing;
impl Drop for Observing {
    fn drop(&mut self) {
        OBSERVING.with(|active| active.set(false));
    }
}

/// What one observed run registered, and what the watched owner held as it was freed.
#[derive(Debug)]
struct Observations {
    registered: usize,
    len: usize,
    block: Option<custody::Block>,
}

fn observed(run: impl FnOnce()) -> Observations {
    REGISTERED.with(|seen| seen.set((0, 0)));
    let freed = custody::ALLOCATOR.armed_here(b"", || {
        OBSERVING.with(|active| active.set(true));
        let watching = Observing;
        run();
        drop(watching);
    });
    let (registered, len) = REGISTERED.with(Cell::get);
    Observations {
        registered,
        len,
        block: freed.block,
    }
}

fn assert_one_wiped(observations: Observations) {
    // Exactly one initialized owned phrase/formatted failure is constructed by each call. A
    // mutation bypassing its guard removes its registration and therefore fails this assertion.
    assert_eq!(observations.registered, 1, "{observations:?}");
    assert!(observations.len > 0);
    // Freed in the scope (`Some`), and wiped: a reallocated or unwiped owner reads non-zero.
    assert_eq!(observations.block, custody::WIPED, "{observations:?}");
}

fn live() -> std::sync::Arc<Live> {
    Live::new(
        crate::config::open(br#"{"url":"https://svc:PASSWORDCANARY@hooks.example/key"}"#).unwrap(),
    )
}

#[test]
fn the_real_head_reader_wipes_its_lossy_phrase_on_return_and_unwind() {
    for unwind in [false, true] {
        let live = live();
        let response = ExchangeResponse {
            status: 503,
            reason: Some(b"denied PASSWORDCANARY \xff".to_vec()),
            ..ExchangeResponse::default()
        };
        let observations = observed(|| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let reader: ReplyReader = if unwind {
                    |_: u16, _: Option<&str>, _: &[u8]| -> Result<serde_json::Value, String> {
                        panic!("exercise the real head reader's unwind path")
                    }
                } else {
                    crate::reply::interpret
                };
                read_head(&live, reader, &response, &[])
            }));
            assert_eq!(result.is_err(), unwind);
            if let Ok(result) = result {
                let error = result.unwrap_err();
                assert!(!error.contains("PASSWORDCANARY"), "{error}");
            }
        });
        assert_one_wiped(observations);
    }
}

#[test]
fn the_real_transport_error_formatter_wipes_its_unscrubbed_text() {
    let live = live();
    for cause in [
        ConnFailure::Failed("denied PASSWORDCANARY".to_owned()),
        ConnFailure::Refused("refused PASSWORDCANARY".to_owned()),
    ] {
        let observations = observed(|| {
            let error = transport_failure(&live, &cause);
            assert!(!error.contains("PASSWORDCANARY"), "{error}");
        });
        assert_one_wiped(observations);
    }
}

#[test]
fn the_actual_failure_owner_wipes_each_owned_cause() {
    use busbar_contract::abi::sdk::exchange::OpFailure;
    for cause in [
        OpFailure::Conn(ConnFailure::Failed("FAILED-CANARY".to_owned())),
        OpFailure::Conn(ConnFailure::Refused("REFUSED-CANARY".to_owned())),
        OpFailure::Unbuilt("UNBUILT-CANARY".to_owned()),
    ] {
        let observations = observed(|| {
            let cause = crate::owners::Failure(cause);
            match &cause.0 {
                OpFailure::Unbuilt(text)
                | OpFailure::Conn(ConnFailure::Failed(text) | ConnFailure::Refused(text)) => {
                    observe(text.as_bytes());
                }
                _ => unreachable!(),
            }
            drop(cause);
        });
        assert_one_wiped(observations);
    }
}

pub(crate) fn observe_failure(cause: &busbar_contract::abi::sdk::exchange::OpFailure) {
    use busbar_contract::abi::sdk::exchange::OpFailure;
    match cause {
        OpFailure::Unbuilt(text)
        | OpFailure::Conn(ConnFailure::Failed(text) | ConnFailure::Refused(text)) => {
            observe(text.as_bytes());
        }
        _ => {}
    }
}
