//! LEFT OUT of R131 (SDK-SAFE-TEST-HOST STH-P port of this repository; not ported, not deleted):
//! the failed response reader's wipe is observed on an `ExchangeFailure` the real SDK builds, and
//! a plugin test can reach one only through a forged host (`Host::test_from_raw` over zeroed
//! `HostTables`) and a raw `Safe::<_>::enter`. It needs an SDK row: a builder-failed
//! `ExchangeFailure` from test code (or `sdk_host`'s safe entry for a plugin's in-src tests).
//! The observation itself is the ported `Watch` harness of the parent module.

use super::{assert_one_wiped, observed};

/// The real SDK constructs ExchangeFailure; its private fields are never forged by this fixture.
fn builder_failure() -> busbar_contract::abi::sdk::exchange::ExchangeFailure {
    use busbar_contract::abi::mechanism::call::{OutHead, Outcome};
    use busbar_contract::abi::mechanism::lifecycle::{slot, ValidateIn};
    use busbar_contract::abi::mechanism::ticket::HostTables;
    use busbar_contract::abi::sdk::conn::Host;
    use busbar_contract::abi::sdk::door::{blank_out, Entry};
    use busbar_contract::abi::sdk::exchange::{ExchangeFailure, Op};
    use busbar_contract::abi::sdk::{Instance, Lent, Out, Safe, SafeSlot};
    use std::cell::RefCell;
    use std::task::Poll;

    thread_local! {
        static FAILURE: RefCell<Option<ExchangeFailure>> = const { RefCell::new(None) };
    }
    struct Builder;
    impl SafeSlot for Builder {
        type Kind = busbar_contract::plugin::markers::HookKind;
        type In = ValidateIn;
        type Out = OutHead;
        type State = ();

        fn call(
            instance: Instance<'_, (), busbar_contract::plugin::markers::HookKind>,
            _: Lent<'_, ValidateIn>,
            _: Out<'_, OutHead>,
        ) -> Outcome {
            // SAFETY: HostTables consists of integer handles, optional callbacks and raw pointers;
            // all-zero means no context, callbacks or nested tables. No connector is called: the
            // request builder returns its error before the exchange attempts any host operation.
            let mut tables: HostTables = unsafe { std::mem::zeroed() };
            tables.size = std::mem::size_of::<HostTables>() as u32;
            // SAFETY: every nested table is NULL and there are no callable function pointers.
            let host = unsafe { Host::test_from_raw(&tables) };
            let op = Op::new(&instance, Some(&host));
            let result = op.exchange_sealed_bounded_with_head(0, None, 1024, false, || {
                Err("UNBUILT-CUSTODY-CANARY".to_owned())
            });
            let Poll::Ready(Err(failure)) = result else {
                panic!("builder failure must be immediate");
            };
            FAILURE.with(|saved| *saved.borrow_mut() = Some(failure));
            Outcome::Ready
        }
    }
    // SAFETY: ValidateIn is a plain ABI record of integer fields and pointers; zeroed pointers
    // denote absent blobs and reason buffer. The exact size and slot are supplied below.
    let mut input: ValidateIn = unsafe { std::mem::zeroed() };
    input.head.size = std::mem::size_of::<ValidateIn>() as u32;
    input.head.op = slot::VALIDATE;
    let mut output = blank_out::<OutHead>();
    // SAFETY: this is a validate call with no instance, no lent memory and private complete ABI
    // records. Safe<Builder> constructs the SDK Instance under the normal entry contract.
    let outcome = unsafe {
        Safe::<Builder>::enter(std::ptr::null_mut(), slot::VALIDATE, &input, &mut output)
    };
    assert_eq!(outcome, Outcome::Ready);
    FAILURE.with(|saved| saved.borrow_mut().take().expect("SDK returned failure"))
}

#[test]
fn the_real_failed_response_reader_wipes_its_cause_on_return_and_unwind() {
    for unwind in [false, true] {
        let failure = builder_failure();
        let observations = observed(|| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::door::read_failed_response(failure, |failure| {
                    assert!(failure.head().is_none());
                    assert!(!unwind, "exercise failed response reader unwind");
                    let cause = failure.into_failure();
                    assert!(matches!(
                        &cause.0,
                        busbar_contract::abi::sdk::exchange::OpFailure::Unbuilt(text)
                            if text == "UNBUILT-CUSTODY-CANARY"
                    ));
                });
            }));
            assert_eq!(result.is_err(), unwind);
        });
        assert_one_wiped(observations);
    }
}
