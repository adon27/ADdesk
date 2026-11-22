//! Capture that survives the screen going away.
//!
//! Windows refuses screen capture while the lock screen or another secure
//! desktop is up, while the display is off, or while the session is
//! disconnected, and drops an open capture when that happens or when the
//! resolution changes. A host should not exit over any of that: it should keep
//! the last picture, try again, and carry on when the screen is back.
//! [`ResilientCapture`] does exactly that around any [`CaptureSource`].

use std::time::{Duration, Instant};

use crate::{CaptureError, Frame, ScreenCapturer};

/// Something that can open a screen capturer, and give the current picture
/// right after opening (DXGI's first acquire carries no image).
pub trait CaptureSource {
    type Capturer: ScreenCapturer;
    fn open(&mut self) -> Result<Self::Capturer, CaptureError>;
    fn first_picture(&mut self, capturer: &mut Self::Capturer) -> Result<Frame, CaptureError>;
}

/// What one call to [`ResilientCapture::next`] produced.
#[derive(Debug)]
pub enum Captured {
    /// Capture has just (re)started: the current picture. Send it as a key
    /// frame; its size may differ from before (a resolution change).
    Fresh(Frame),
    /// The screen changed.
    Changed(Frame),
    /// Nothing changed within the timeout.
    Unchanged,
    /// The screen cannot be captured right now (see
    /// [`ResilientCapture::reason`]); keep the last picture and call again.
    Unavailable,
}

/// Wraps a [`CaptureSource`], reopening it after it is lost or refused.
pub struct ResilientCapture<S: CaptureSource> {
    source: S,
    capturer: Option<S::Capturer>,
    retry_at: Option<Instant>,
    backoff: Duration,
    min_backoff: Duration,
    max_backoff: Duration,
    reason: Option<String>,
}

impl<S: CaptureSource> ResilientCapture<S> {
    /// Retries start at 250 ms apart and slow to once a second, so capture
    /// resumes within ~1 s of the screen coming back. (Measured: with a 2 s cap
    /// a retry that just missed the end of a refusal cost a full 2 s. Each
    /// attempt costs ~50-65 ms, as it creates a GPU device, so once a second is
    /// ~6% of one core while the screen is away.)
    pub fn new(source: S) -> Self {
        Self::with_backoff(source, Duration::from_millis(250), Duration::from_secs(1))
    }

    pub fn with_backoff(source: S, min_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            source,
            capturer: None,
            retry_at: None,
            backoff: min_backoff,
            min_backoff,
            max_backoff,
            reason: None,
        }
    }

    /// True while a capturer is open.
    pub fn is_capturing(&self) -> bool {
        self.capturer.is_some()
    }

    /// Why the screen was last unavailable (cleared when capture resumes).
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Waits up to `timeout` for the next picture. Only a fatal error (one
    /// that will not pass by itself) is returned as `Err`.
    pub fn next(&mut self, timeout: Duration) -> Result<Captured, CaptureError> {
        if let Some(capturer) = self.capturer.as_mut() {
            return match capturer.next_frame(timeout) {
                Ok(frame) => Ok(Captured::Changed(frame)),
                Err(CaptureError::Timeout) => Ok(Captured::Unchanged),
                Err(e) if e.is_transient() => {
                    // Drop the old capturer *before* reopening: only one
                    // duplication of an output may exist in a process. Reopen
                    // straight away (a resolution change recovers at once).
                    self.capturer = None;
                    self.retry_at = None;
                    self.backoff = self.min_backoff;
                    self.reason = Some(e.to_string());
                    Ok(Captured::Unavailable)
                }
                Err(e) => Err(e),
            };
        }

        // Not capturing: wait out the backoff, then try to (re)open.
        let now = Instant::now();
        if let Some(at) = self.retry_at {
            if now < at {
                std::thread::sleep((at - now).min(timeout));
                return Ok(Captured::Unavailable);
            }
        }
        let opened = match self.source.open() {
            Ok(mut capturer) => match self.source.first_picture(&mut capturer) {
                Ok(frame) => Ok((capturer, frame)),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match opened {
            Ok((capturer, frame)) => {
                self.capturer = Some(capturer);
                self.retry_at = None;
                self.backoff = self.min_backoff;
                self.reason = None;
                Ok(Captured::Fresh(frame))
            }
            Err(e) if e.is_transient() => {
                self.reason = Some(e.to_string());
                self.retry_at = Some(Instant::now() + self.backoff);
                self.backoff = (self.backoff * 2).min(self.max_backoff);
                Ok(Captured::Unavailable)
            }
            Err(e) => Err(e),
        }
    }
}

/// The real thing on Windows: DXGI Desktop Duplication, with the first picture
/// from a GDI grab.
#[cfg(windows)]
pub struct DxgiSource;

#[cfg(windows)]
impl CaptureSource for DxgiSource {
    type Capturer = crate::DxgiCapturer;
    fn open(&mut self) -> Result<crate::DxgiCapturer, CaptureError> {
        crate::DxgiCapturer::new()
    }
    fn first_picture(&mut self, capturer: &mut crate::DxgiCapturer) -> Result<Frame, CaptureError> {
        let (w, h) = capturer.size();
        crate::grab_screen_gdi(w, h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn frame(tag: u8, w: u32) -> Frame {
        Frame {
            width: w,
            height: 2,
            stride: w * 4,
            data: vec![tag; (w * 2 * 4) as usize],
        }
    }

    /// A capturer that plays back a script of results, then times out.
    struct FakeCapturer {
        script: VecDeque<Result<Frame, CaptureError>>,
    }
    impl ScreenCapturer for FakeCapturer {
        fn next_frame(&mut self, _t: Duration) -> Result<Frame, CaptureError> {
            self.script.pop_front().unwrap_or(Err(CaptureError::Timeout))
        }
    }

    /// A source whose opens follow a script. Each successful open hands out
    /// the next capturer script and first picture.
    struct FakeSource {
        opens: VecDeque<Result<(Vec<Result<Frame, CaptureError>>, Frame), CaptureError>>,
        pending_first: Option<Frame>,
        opened: usize,
    }
    impl CaptureSource for FakeSource {
        type Capturer = FakeCapturer;
        fn open(&mut self) -> Result<FakeCapturer, CaptureError> {
            match self.opens.pop_front().expect("no more scripted opens") {
                Ok((script, first)) => {
                    self.opened += 1;
                    self.pending_first = Some(first);
                    Ok(FakeCapturer { script: script.into() })
                }
                Err(e) => Err(e),
            }
        }
        fn first_picture(&mut self, _c: &mut FakeCapturer) -> Result<Frame, CaptureError> {
            Ok(self.pending_first.take().unwrap())
        }
    }

    fn denied() -> CaptureError {
        CaptureError::Unavailable("DuplicateOutput: Access is denied".into())
    }

    fn quick(source: FakeSource) -> ResilientCapture<FakeSource> {
        ResilientCapture::with_backoff(source, Duration::from_millis(1), Duration::from_millis(4))
    }

    fn next(c: &mut ResilientCapture<FakeSource>) -> Captured {
        c.next(Duration::from_millis(5)).expect("no fatal error")
    }

    #[test]
    fn waits_while_refused_then_starts_with_a_fresh_picture() {
        let mut c = quick(FakeSource {
            opens: VecDeque::from([Err(denied()), Err(denied()), Ok((vec![Ok(frame(2, 4))], frame(1, 4)))]),
            pending_first: None,
            opened: 0,
        });
        assert!(matches!(next(&mut c), Captured::Unavailable));
        assert!(c.reason().unwrap().contains("Access is denied"));
        // Keep calling until the source lets us in.
        let first = loop {
            match next(&mut c) {
                Captured::Unavailable => continue,
                other => break other,
            }
        };
        assert!(matches!(first, Captured::Fresh(f) if f.data[0] == 1));
        assert!(c.reason().is_none());
        assert!(matches!(next(&mut c), Captured::Changed(f) if f.data[0] == 2));
        assert!(matches!(next(&mut c), Captured::Unchanged));
    }

    #[test]
    fn reopens_after_capture_is_lost_mid_session() {
        let mut c = quick(FakeSource {
            opens: VecDeque::from([
                Ok((vec![Ok(frame(2, 4)), Err(CaptureError::AccessLost)], frame(1, 4))),
                // Locked: refused a couple of times...
                Err(denied()),
                Err(denied()),
                // ...then back, at a new resolution.
                Ok((vec![], frame(3, 8))),
            ]),
            pending_first: None,
            opened: 0,
        });
        assert!(matches!(next(&mut c), Captured::Fresh(_)));
        assert!(matches!(next(&mut c), Captured::Changed(_)));
        assert!(matches!(next(&mut c), Captured::Unavailable)); // lost
        assert!(!c.is_capturing());
        let back = loop {
            match next(&mut c) {
                Captured::Unavailable => continue,
                other => break other,
            }
        };
        assert!(matches!(back, Captured::Fresh(f) if f.width == 8 && f.data[0] == 3));
        assert_eq!(c.source.opened, 2);
    }

    #[test]
    fn a_fatal_error_is_returned_not_retried() {
        let mut c = quick(FakeSource {
            opens: VecDeque::from([Err(CaptureError::Other("no GPU".into()))]),
            pending_first: None,
            opened: 0,
        });
        assert!(c.next(Duration::from_millis(5)).is_err());
    }

    #[test]
    fn backoff_grows_and_is_capped_and_does_not_spin() {
        // 40 refusals; with 1..4 ms backoff the source must not be asked on
        // every call while a backoff is running.
        let mut opens: VecDeque<_> = (0..40).map(|_| Err(denied())).collect();
        opens.push_back(Ok((vec![], frame(1, 4))));
        let mut c = quick(FakeSource { opens, pending_first: None, opened: 0 });
        let start = Instant::now();
        let mut calls = 0;
        loop {
            calls += 1;
            if let Captured::Fresh(_) = next(&mut c) {
                break;
            }
        }
        // 41 opens needed; each wait after the first few is the 4 ms cap.
        assert!(start.elapsed() >= Duration::from_millis(100), "did not wait between attempts");
        assert!(calls >= 41);
    }
}
