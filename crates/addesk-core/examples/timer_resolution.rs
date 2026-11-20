//! Diagnostic: how long do short tokio sleeps really take on this machine?
//!
//! str0m's pacer wants to wake every few milliseconds. If the OS timer is
//! coarse (Windows defaults to a 15.6 ms tick), those wakeups come late, the
//! pacer sends in big gaps, and bandwidth probes under-measure the link.
//!
//! `cargo run -p addesk-core --example timer_resolution --release`
//! Pass `1ms` to request 1 ms timers first (Windows `timeBeginPeriod(1)`).

use std::time::{Duration, Instant};

#[cfg(windows)]
#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
}

fn main() {
    let want_1ms = std::env::args().nth(1).as_deref() == Some("1ms");
    #[cfg(windows)]
    if want_1ms {
        let rc = unsafe { timeBeginPeriod(1) };
        println!("timeBeginPeriod(1) -> {rc} (0 = ok)");
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        for target_ms in [1u64, 2, 5] {
            let mut actual = Vec::new();
            for _ in 0..100 {
                let t = Instant::now();
                tokio::time::sleep_until(tokio::time::Instant::from_std(t + Duration::from_millis(target_ms))).await;
                actual.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            actual.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!(
                "sleep {target_ms} ms -> median {:.2} ms, p90 {:.2} ms, max {:.2} ms",
                actual[50], actual[90], actual[99]
            );
        }
    });
}
