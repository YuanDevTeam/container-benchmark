//! Owned absolute timers for the Mac pressure generator; no thread or fallback.
use serde_json::{Value, json};
use std::{io, time::Instant};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Backend {
    Ordinary,
    DarwinCritical,
}

impl Backend {
    pub(crate) fn from_manifest(value: &Value) -> io::Result<Self> {
        match value.get("generatorTimerBackend").and_then(Value::as_str) {
            Some("ordinary") => Ok(Self::Ordinary),
            Some("darwin-critical") => Ok(Self::DarwinCritical),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "explicit timer backend required",
            )),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::DarwinCritical => "darwin-critical",
        }
    }
}

pub(crate) fn qos_scheduling_receipt(role: &str) -> Value {
    json!({"schemaVersion":1,"kind":"qos","ownerRole":role,"nativePolicyRequested":false,
        "selfPortAcquired":false,"cleanupReturned":true,"healthy":true})
}

#[cfg(any(target_os = "macos", test))]
mod state {
    use super::*;

    pub(super) const CALIBRATION_LIMIT_NS: u64 = 10_000;
    pub(super) const CALIBRATION_ATTEMPTS: u32 = 16;
    const READ_RETRIES: usize = 16;

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    pub(super) fn ceil_ratio(value: u128, multiply: u32, divide: u32) -> io::Result<u128> {
        if multiply == 0 || divide == 0 {
            return Err(invalid("invalid timer timebase"));
        }
        let product = value
            .checked_mul(u128::from(multiply))
            .ok_or_else(|| invalid("timer conversion overflow"))?;
        product
            .checked_add(u128::from(divide - 1))
            .map(|v| v / u128::from(divide))
            .ok_or_else(|| invalid("timer conversion overflow"))
    }

    #[derive(Clone, Debug)]
    pub(super) struct Calibration {
        pub(super) anchor: Instant,
        pub(super) mach_after: u64,
        pub(super) numer: u32,
        pub(super) denom: u32,
        pub(super) uncertainty_ns: u64,
        pub(super) attempts: u32,
    }

    impl Calibration {
        pub(super) fn bracket(
            anchor: Instant,
            before: u64,
            after: u64,
            numer: u32,
            denom: u32,
            attempts: u32,
        ) -> io::Result<Self> {
            let width = after
                .checked_sub(before)
                .ok_or_else(|| invalid("reversed Mach calibration"))?;
            let uncertainty = ceil_ratio(u128::from(width), numer, denom)?;
            if !(1..=CALIBRATION_ATTEMPTS).contains(&attempts)
                || uncertainty > u128::from(CALIBRATION_LIMIT_NS)
            {
                return Err(invalid("Mach calibration uncertainty exceeds bound"));
            }
            Ok(Self {
                anchor,
                mach_after: after,
                numer,
                denom,
                uncertainty_ns: uncertainty as u64,
                attempts,
            })
        }

        pub(super) fn deadline(&self, deadline: Instant) -> io::Result<i64> {
            let delta = deadline
                .checked_duration_since(self.anchor)
                .ok_or_else(|| invalid("timer deadline before anchor"))?;
            let ticks = ceil_ratio(delta.as_nanos(), self.denom, self.numer)?;
            let absolute = u128::from(self.mach_after)
                .checked_add(ticks)
                .ok_or_else(|| invalid("timer deadline overflow"))?;
            if absolute == 0 || absolute > i64::MAX as u128 {
                return Err(invalid("timer deadline outside positive int64"));
            }
            Ok(absolute as i64)
        }

        fn receipt(&self) -> Value {
            json!({"healthy":true,"clock":"mach_absolute_time","usesContinuous":false,
                "attempts":self.attempts,"maxAttempts":CALIBRATION_ATTEMPTS,
                "uncertaintyNanoseconds":self.uncertainty_ns,"maxUncertaintyNanoseconds":CALIBRATION_LIMIT_NS,
                "numer":self.numer,"denom":self.denom,"mapping":"after-upper-bound-plus-ceil","activeRecalibrations":0})
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(super) struct Event {
        pub(super) ident: u64,
        pub(super) udata: u64,
        pub(super) data: i64,
        pub(super) timer: bool,
        pub(super) one_shot: bool,
        pub(super) error: bool,
        pub(super) eof: bool,
    }

    #[derive(Clone, Copy)]
    pub(super) struct Closed {
        pub(super) rc: i32,
        pub(super) errno: Option<i32>,
    }

    pub(super) trait Kernel {
        fn add(&self, ident: u64, mach_deadline: i64) -> io::Result<()>;
        fn delete(&self, ident: u64) -> io::Result<()>;
        fn event(&self, blocking: bool) -> io::Result<Option<Event>>;
        fn close_once(&mut self) -> Closed;
    }

    #[derive(Clone, Copy, Debug)]
    enum Armed {
        Idle,
        Waiting { deadline: Instant, ident: u64 },
        Delivered { deadline: Instant },
    }

    #[derive(Default)]
    struct Counts {
        registration_attempts: u64,
        registration: u64,
        delivery: u64,
        cancel_attempts: u64,
        cancel: u64,
        reused: u64,
        past: u64,
        empty: u64,
        read_eintr: u64,
    }

    pub(super) struct Logic {
        calibration: Calibration,
        armed: Armed,
        next_ident: u64,
        counts: Counts,
        healthy: bool,
        failure_stage: Option<&'static str>,
        error_kind: Option<io::ErrorKind>,
    }

    impl Logic {
        pub(super) fn new(calibration: Calibration) -> Self {
            Self {
                calibration,
                armed: Armed::Idle,
                next_ident: 1,
                counts: Counts::default(),
                healthy: true,
                failure_stage: None,
                error_kind: None,
            }
        }

        pub(super) fn failed(&mut self, stage: &'static str, error: io::Error) -> io::Error {
            self.healthy = false;
            if self.failure_stage.is_none() {
                self.failure_stage = Some(stage);
                self.error_kind = Some(error.kind());
            }
            error
        }

        fn retire(&mut self, kernel: &impl Kernel) -> io::Result<()> {
            if let Armed::Waiting { ident, .. } = self.armed {
                self.counts.cancel_attempts += 1;
                // No ENOENT exception: a delivered one-shot is represented by
                // Delivered and never enters this branch.
                kernel
                    .delete(ident)
                    .map_err(|error| self.failed("cancel", error))?;
                self.counts.cancel += 1;
            }
            self.armed = Armed::Idle;
            Ok(())
        }

        pub(super) fn prepare(
            &mut self,
            kernel: &impl Kernel,
            deadline: Instant,
            now: Instant,
        ) -> io::Result<bool> {
            if !self.healthy {
                return Err(invalid("timer owner is poisoned"));
            }
            match self.armed {
                Armed::Waiting { deadline: old, .. } if old == deadline && now < deadline => {
                    self.counts.reused += 1;
                    return Ok(false);
                }
                Armed::Delivered { deadline: old } if old == deadline => {
                    self.counts.reused += 1;
                    return if now >= deadline {
                        Ok(true)
                    } else {
                        Err(self.failed(
                            "early-latch",
                            invalid("timer latch precedes original deadline"),
                        ))
                    };
                }
                _ => {}
            }
            self.retire(kernel)?;
            if now >= deadline {
                self.counts.past += 1;
                self.armed = Armed::Delivered { deadline };
                return Ok(true);
            }
            let mach = self
                .calibration
                .deadline(deadline)
                .map_err(|error| self.failed("deadline", error))?;
            let ident = self.next_ident;
            self.next_ident = self
                .next_ident
                .checked_add(1)
                .ok_or_else(|| self.failed("ident", invalid("timer ident exhausted")))?;
            self.counts.registration_attempts += 1;
            // In particular, do not retry EINTR: the install state is unknown.
            kernel
                .add(ident, mach)
                .map_err(|error| self.failed("register", error))?;
            self.counts.registration += 1;
            self.armed = Armed::Waiting { deadline, ident };
            Ok(false)
        }

        pub(super) fn read(
            &mut self,
            kernel: &impl Kernel,
            blocking: bool,
        ) -> io::Result<Option<Event>> {
            for _ in 0..READ_RETRIES {
                match kernel.event(blocking) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        self.counts.read_eintr += 1
                    }
                    Err(error) => return Err(self.failed("event", error)),
                    Ok(None) => {
                        self.counts.empty += 1;
                        return Ok(None);
                    }
                    Ok(event) => return Ok(event),
                }
            }
            Err(self.failed(
                "event-eintr-budget",
                io::Error::new(
                    io::ErrorKind::Interrupted,
                    "timer event retry budget exhausted",
                ),
            ))
        }

        pub(super) fn accept(&mut self, event: Event, now: Instant) -> io::Result<()> {
            let Armed::Waiting { deadline, ident } = self.armed else {
                return Err(self.failed(
                    "unexpected-event",
                    invalid("timer event has no active owner"),
                ));
            };
            if !event.timer
                || !event.one_shot
                || event.error
                || event.eof
                || event.ident != ident
                || event.udata != ident
                || event.data != 1
            {
                return Err(self.failed("event-identity", invalid("timer event identity differs")));
            }
            self.counts.delivery += 1;
            // Retain this latch across cancellation of the borrowing future.
            // The one-shot was deleted on delivery; no later DELETE is needed.
            self.armed = Armed::Delivered { deadline };
            if now < deadline {
                return Err(self.failed(
                    "early-delivery",
                    invalid("native timer preceded original deadline"),
                ));
            }
            Ok(())
        }

        pub(super) fn finish(
            mut self,
            mut kernel: impl Kernel,
            deregistered_attempt: bool,
        ) -> Value {
            let _ = self.retire(&kernel);
            let closed = kernel.close_once();
            if closed.rc != 0 {
                let error = closed
                    .errno
                    .map(io::Error::from_raw_os_error)
                    .unwrap_or_else(|| invalid("timer close failed"));
                let _ = self.failed("close", error);
            }
            json!({"schemaVersion":1,"backend":"darwin-critical","nativeTimerCreated":true,
                "healthy":self.healthy && closed.rc == 0,"closed":closed.rc == 0,"closeRc":closed.rc,"closeErrno":closed.errno,
                "deregisterAttempted":deregistered_attempt,
                "deregisterResult":if deregistered_attempt {"NOT_EXPOSED_BY_TOKIO"} else {"NOT_APPLICABLE"},
                "threadCreated":false,"registrationAttempts":self.counts.registration_attempts,"registrationCount":self.counts.registration,
                "deliveryCount":self.counts.delivery,"cancelAttempts":self.counts.cancel_attempts,"cancelCount":self.counts.cancel,
                "reusedDeadlineCount":self.counts.reused,"pastDeadlineCount":self.counts.past,
                "emptyDrainCount":self.counts.empty,"readOnlyEintrRetries":self.counts.read_eintr,
                "failureStage":self.failure_stage,"errorKind":self.error_kind.map(|kind|format!("{kind:?}")),
                "calibration":self.calibration.receipt()})
        }
    }

    // Only the blocking wrapper uses this; it creates no thread itself.
    pub(super) fn block(
        logic: &mut Logic,
        kernel: &impl Kernel,
        deadline: Instant,
    ) -> io::Result<()> {
        if logic.prepare(kernel, deadline, Instant::now())? {
            return Ok(());
        }
        let Some(event) = logic.read(kernel, true)? else {
            return Err(logic.failed(
                "blocking-empty",
                invalid("blocking timer read returned no event"),
            ));
        };
        logic.accept(event, Instant::now())
    }

    pub(super) fn calibration_width(
        anchor: Instant,
        before: u64,
        after: u64,
        numer: u32,
        denom: u32,
        attempt: u32,
    ) -> io::Result<Calibration> {
        Calibration::bracket(anchor, before, after, numer, denom, attempt)
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::{state::*, *};
    use std::os::fd::{AsRawFd, RawFd};
    use tokio::io::{Interest, unix::AsyncFd};

    // Public SDK ABI. libc's Mach reexports are deprecated in favor of a
    // separate binding crate; these APIs themselves remain public.
    #[repr(C)]
    struct MachTimebase {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_timebase_info(info: *mut MachTimebase) -> i32;
        fn mach_absolute_time() -> u64;
    }

    struct NativeKernel {
        fd: Option<RawFd>,
    }

    impl NativeKernel {
        fn new() -> io::Result<Self> {
            // SAFETY: public descriptor factory, no borrowed input.
            let fd = unsafe { libc::kqueue() };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let owner = Self { fd: Some(fd) };
            // Descriptor flags only; F_SETFL/O_NONBLOCK is not supported by
            // kqueue. Every async operation below uses zero timeout instead.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
            {
                return Err(io::Error::last_os_error()); // owner Drop closes once
            }
            Ok(owner)
        }

        fn change(&self, ident: u64, deadline: Option<i64>) -> io::Result<()> {
            let add = deadline.is_some();
            let change = libc::kevent64_s {
                ident,
                filter: libc::EVFILT_TIMER,
                flags: if add {
                    libc::EV_ADD | libc::EV_ONESHOT | libc::EV_RECEIPT
                } else {
                    libc::EV_DELETE | libc::EV_RECEIPT
                },
                fflags: if add {
                    libc::NOTE_MACHTIME | libc::NOTE_ABSOLUTE | libc::NOTE_CRITICAL
                } else {
                    0
                },
                data: deadline.unwrap_or(0),
                udata: ident,
                ext: [0, 0],
            };
            let mut receipt = libc::kevent64_s {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: 0,
                ext: [0, 0],
            };
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: stable live fd, initialized single change/output records;
            // EV_RECEIPT plus zero timeout never blocks or drains normal events.
            let rc =
                unsafe { libc::kevent64(self.as_raw_fd(), &change, 1, &mut receipt, 1, 0, &zero) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            if rc != 1
                || receipt.ident != ident
                || receipt.filter != libc::EVFILT_TIMER
                || receipt.flags & libc::EV_ERROR == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "timer receipt identity differs",
                ));
            }
            if receipt.data != 0 {
                let errno = i32::try_from(receipt.data).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "timer receipt errno outside int32",
                    )
                })?;
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        }
    }

    impl AsRawFd for NativeKernel {
        fn as_raw_fd(&self) -> RawFd {
            self.fd.expect("native timer fd already consumed")
        }
    }

    impl Kernel for NativeKernel {
        fn add(&self, ident: u64, deadline: i64) -> io::Result<()> {
            self.change(ident, Some(deadline))
        }
        fn delete(&self, ident: u64) -> io::Result<()> {
            self.change(ident, None)
        }
        fn event(&self, blocking: bool) -> io::Result<Option<Event>> {
            let mut event = libc::kevent64_s {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: 0,
                ext: [0, 0],
            };
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let timeout = if blocking { std::ptr::null() } else { &zero };
            // SAFETY: no changelist, valid output, stable fd; async path polls.
            let rc = unsafe {
                libc::kevent64(
                    self.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    &mut event,
                    1,
                    0,
                    timeout,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            if rc == 0 {
                return Ok(None);
            }
            if rc != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected timer event count",
                ));
            }
            Ok(Some(Event {
                ident: event.ident,
                udata: event.udata,
                data: event.data,
                timer: event.filter == libc::EVFILT_TIMER,
                one_shot: event.flags & libc::EV_ONESHOT != 0,
                error: event.flags & libc::EV_ERROR != 0,
                eof: event.flags & libc::EV_EOF != 0,
            }))
        }
        fn close_once(&mut self) -> Closed {
            let Some(fd) = self.fd.take() else {
                return Closed {
                    rc: -1,
                    errno: Some(libc::EBADF),
                };
            };
            // SAFETY: take revokes ownership before the only close. EINTR is
            // not retried: fd reuse must never cause an unrelated close.
            let rc = unsafe { libc::close(fd) };
            Closed {
                rc,
                errno: if rc == 0 {
                    None
                } else {
                    io::Error::last_os_error().raw_os_error()
                },
            }
        }
    }

    impl Drop for NativeKernel {
        fn drop(&mut self) {
            if self.fd.is_some() {
                let _ = self.close_once();
            }
        }
    }

    fn calibrate() -> io::Result<Calibration> {
        let mut info = MachTimebase { numer: 0, denom: 0 };
        // SAFETY: initialized output record for the public Mach API.
        if unsafe { mach_timebase_info(&mut info) } != 0 || info.numer == 0 || info.denom == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Mach timebase unavailable",
            ));
        }
        for attempt in 1..=CALIBRATION_ATTEMPTS {
            let before = unsafe { mach_absolute_time() };
            let anchor = Instant::now();
            let after = unsafe { mach_absolute_time() };
            if let Ok(calibration) =
                calibration_width(anchor, before, after, info.numer, info.denom, attempt)
            {
                return Ok(calibration);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Mach calibration failed within sixteen samples",
        ))
    }

    pub(crate) struct BlockingTimer {
        kernel: NativeKernel,
        logic: Logic,
    }
    impl BlockingTimer {
        pub(crate) fn new() -> io::Result<Self> {
            let calibration = calibrate()?;
            Ok(Self {
                kernel: NativeKernel::new()?,
                logic: Logic::new(calibration),
            })
        }
        pub(crate) fn wait_until(&mut self, deadline: Instant) -> io::Result<()> {
            block(&mut self.logic, &self.kernel, deadline)
        }
        pub(crate) fn finish(self) -> Value {
            self.logic.finish(self.kernel, false)
        }
    }

    pub(crate) struct AsyncTimer {
        io: AsyncFd<NativeKernel>,
        logic: Logic,
    }
    impl AsyncTimer {
        pub(crate) fn new() -> io::Result<Self> {
            tokio::runtime::Handle::try_current()
                .map_err(|_| io::Error::other("timer requires an I/O runtime"))?;
            let calibration = calibrate()?;
            let kernel = NativeKernel::new()?;
            // SAFETY: NativeKernel uniquely owns an unchanged fd until
            // into_inner/Drop deregisters; async operations use zero timeout.
            let io = match unsafe { AsyncFd::register_with_interest(kernel, Interest::READABLE) } {
                Ok(io) => io,
                Err(error) => {
                    let (kernel, error) = error.into_parts();
                    drop(kernel);
                    return Err(error);
                }
            };
            Ok(Self {
                io,
                logic: Logic::new(calibration),
            })
        }
        pub(crate) async fn wait_until(
            &mut self,
            deadline: tokio::time::Instant,
        ) -> io::Result<()> {
            let original = deadline.into_std();
            if self
                .logic
                .prepare(self.io.get_ref(), original, Instant::now())?
            {
                return Ok(());
            }
            loop {
                let mut guard = self
                    .io
                    .readable()
                    .await
                    .map_err(|error| self.logic.failed("readable", error))?;
                match guard.try_io(|io| {
                    self.logic
                        .read(io.get_ref(), false)?
                        .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
                }) {
                    Err(_would_block) => continue,
                    Ok(Err(error)) => return Err(error),
                    Ok(Ok(event)) => return self.logic.accept(event, Instant::now()),
                }
            }
        }
        pub(crate) fn finish(self) -> Value {
            // Tokio attempts deregistration inside into_inner, but does not
            // expose its result. Do not manufacture a successful deregister rc.
            let kernel = self.io.into_inner();
            self.logic.finish(kernel, true)
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use darwin::{AsyncTimer, BlockingTimer};

#[cfg(not(target_os = "macos"))]
mod unsupported {
    use super::*;
    fn error() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Darwin critical timer requires macOS",
        )
    }
    pub(crate) struct BlockingTimer;
    impl BlockingTimer {
        pub(crate) fn new() -> io::Result<Self> {
            Err(error())
        }
        pub(crate) fn wait_until(&mut self, _deadline: Instant) -> io::Result<()> {
            Err(error())
        }
        pub(crate) fn finish(self) -> Value {
            json!({"backend":"darwin-critical","nativeTimerCreated":false,"healthy":false,"closed":false,"failureStage":"unsupported"})
        }
    }
    pub(crate) struct AsyncTimer;
    impl AsyncTimer {
        pub(crate) fn new() -> io::Result<Self> {
            Err(error())
        }
        pub(crate) async fn wait_until(
            &mut self,
            _deadline: tokio::time::Instant,
        ) -> io::Result<()> {
            Err(error())
        }
        pub(crate) fn finish(self) -> Value {
            json!({"backend":"darwin-critical","nativeTimerCreated":false,"healthy":false,"closed":false,"failureStage":"unsupported"})
        }
    }
}
#[cfg(not(target_os = "macos"))]
pub(crate) use unsupported::{AsyncTimer, BlockingTimer};

#[cfg(test)]
mod tests {
    use super::{state::*, *};
    use std::{cell::RefCell, collections::VecDeque, rc::Rc, time::Duration};

    #[derive(Default)]
    struct Log {
        adds: Vec<(u64, i64)>,
        deletes: Vec<u64>,
        closes: usize,
        events: VecDeque<io::Result<Option<Event>>>,
        add_errno: Option<i32>,
        delete_errno: Option<i32>,
        close_errno: Option<i32>,
    }
    struct FakeKernel {
        log: Rc<RefCell<Log>>,
        owned: bool,
    }
    impl FakeKernel {
        fn new() -> (Self, Rc<RefCell<Log>>) {
            let log = Rc::new(RefCell::new(Log::default()));
            (
                Self {
                    log: log.clone(),
                    owned: true,
                },
                log,
            )
        }
    }
    impl Kernel for FakeKernel {
        fn add(&self, id: u64, time: i64) -> io::Result<()> {
            let mut log = self.log.borrow_mut();
            log.adds.push((id, time));
            log.add_errno
                .map_or(Ok(()), |e| Err(io::Error::from_raw_os_error(e)))
        }
        fn delete(&self, id: u64) -> io::Result<()> {
            let mut log = self.log.borrow_mut();
            log.deletes.push(id);
            log.delete_errno
                .map_or(Ok(()), |e| Err(io::Error::from_raw_os_error(e)))
        }
        fn event(&self, _blocking: bool) -> io::Result<Option<Event>> {
            self.log.borrow_mut().events.pop_front().unwrap_or(Ok(None))
        }
        fn close_once(&mut self) -> Closed {
            assert!(self.owned, "double close");
            self.owned = false;
            let mut log = self.log.borrow_mut();
            log.closes += 1;
            Closed {
                rc: if log.close_errno.is_some() { -1 } else { 0 },
                errno: log.close_errno,
            }
        }
    }
    impl Drop for FakeKernel {
        fn drop(&mut self) {
            if self.owned {
                let _ = self.close_once();
            }
        }
    }
    fn calibration(now: Instant) -> Calibration {
        Calibration::bracket(now, 100, 102, 1, 1, 1).unwrap()
    }
    fn event(id: u64) -> Event {
        Event {
            ident: id,
            udata: id,
            data: 1,
            timer: true,
            one_shot: true,
            error: false,
            eof: false,
        }
    }

    #[test]
    fn manifest_backend_is_explicit_and_closed() {
        assert_eq!(
            Backend::from_manifest(&json!({"generatorTimerBackend":"ordinary"})).unwrap(),
            Backend::Ordinary
        );
        assert_eq!(
            Backend::from_manifest(&json!({"generatorTimerBackend":"darwin-critical"}))
                .unwrap()
                .name(),
            "darwin-critical"
        );
        for bad in [
            json!({}),
            json!({"generatorTimerBackend":null}),
            json!({"generatorTimerBackend":"unknown"}),
            json!({"generatorTimerBackend":true}),
        ] {
            assert!(Backend::from_manifest(&bad).is_err());
        }
    }
    #[test]
    fn calibration_is_bounded_ceil_checked_and_never_decodes_instant() {
        let now = Instant::now();
        assert!(Calibration::bracket(now, 0, 10_001, 1, 1, 1).is_err());
        assert!(Calibration::bracket(now, 2, 1, 1, 1, 1).is_err());
        assert!(Calibration::bracket(now, 0, 0, 0, 1, 1).is_err());
        assert!(Calibration::bracket(now, 0, 0, 1, 1, 17).is_err());
        let c = Calibration::bracket(now, 10, 12, 3, 2, 16).unwrap();
        assert_eq!(c.deadline(now + Duration::from_nanos(1)).unwrap(), 13);
        assert!(ceil_ratio(u128::MAX, 2, 1).is_err());
        let c = Calibration::bracket(now, i64::MAX as u64, i64::MAX as u64, 1, 1, 1).unwrap();
        assert!(c.deadline(now + Duration::from_nanos(1)).is_err());
    }
    #[test]
    fn cancellation_of_borrowing_future_keeps_same_arm_and_delivery_latch() {
        let now = Instant::now();
        let (k, log) = FakeKernel::new();
        let mut logic = Logic::new(calibration(now));
        let d = now + Duration::from_millis(1);
        assert!(!logic.prepare(&k, d, now).unwrap());
        // A dropped borrowing future owns nothing; next borrow reuses the arm.
        assert!(!logic.prepare(&k, d, now).unwrap());
        assert_eq!(log.borrow().adds.len(), 1);
        assert!(log.borrow().deletes.is_empty());
        logic.accept(event(1), d).unwrap();
        assert!(logic.prepare(&k, d, d).unwrap());
        assert!(!logic.prepare(&k, d + Duration::from_millis(1), d).unwrap());
        let r = logic.finish(k, false);
        assert_eq!(r["healthy"], true);
        assert_eq!(r["registrationCount"], 2);
        assert_eq!(r["deliveryCount"], 1);
        assert_eq!(r["cancelCount"], 1);
        assert_eq!(log.borrow().closes, 1);
    }
    #[test]
    fn changed_or_past_deadline_retires_previous_owner_before_new_arm() {
        let now = Instant::now();
        let (k, log) = FakeKernel::new();
        let mut logic = Logic::new(calibration(now));
        assert!(
            !logic
                .prepare(&k, now + Duration::from_millis(1), now)
                .unwrap()
        );
        assert!(
            !logic
                .prepare(&k, now + Duration::from_millis(2), now)
                .unwrap()
        );
        assert_eq!(log.borrow().deletes, vec![1]);
        assert_eq!(log.borrow().adds.len(), 2);
        assert!(logic.prepare(&k, now, now).unwrap());
        assert_eq!(log.borrow().deletes, vec![1, 2]);
        let r = logic.finish(k, false);
        assert_eq!(r["healthy"], true);
        assert_eq!(r["cancelCount"], 2);
    }
    #[test]
    fn unknown_delete_enoent_and_registration_eintr_fail_closed() {
        let now = Instant::now();
        let (k, log) = FakeKernel::new();
        let mut logic = Logic::new(calibration(now));
        log.borrow_mut().add_errno = Some(libc::EINTR);
        assert!(
            logic
                .prepare(&k, now + Duration::from_millis(1), now)
                .is_err()
        );
        assert_eq!(log.borrow().adds.len(), 1);
        let r = logic.finish(k, false);
        assert_eq!(r["healthy"], false);
        assert_eq!(log.borrow().closes, 1);
        let (k, log) = FakeKernel::new();
        let mut logic = Logic::new(calibration(now));
        logic
            .prepare(&k, now + Duration::from_millis(1), now)
            .unwrap();
        log.borrow_mut().delete_errno = Some(libc::ENOENT);
        assert!(
            logic
                .prepare(&k, now + Duration::from_millis(2), now)
                .is_err()
        );
        assert_eq!(log.borrow().adds.len(), 1);
        let r = logic.finish(k, false);
        assert_eq!(r["healthy"], false);
        assert_eq!(log.borrow().closes, 1);
    }
    #[test]
    fn event_identity_early_event_and_interrupted_close_never_pass_or_double_close() {
        let now = Instant::now();
        let d = now + Duration::from_millis(1);
        for bad in [
            event(2),
            Event {
                data: 2,
                ..event(1)
            },
            Event {
                error: true,
                ..event(1)
            },
        ] {
            let (k, log) = FakeKernel::new();
            let mut logic = Logic::new(calibration(now));
            logic.prepare(&k, d, now).unwrap();
            assert!(logic.accept(bad, d).is_err());
            let r = logic.finish(k, false);
            assert_eq!(r["healthy"], false);
            assert_eq!(log.borrow().closes, 1);
        }
        let (k, log) = FakeKernel::new();
        let mut logic = Logic::new(calibration(now));
        logic.prepare(&k, d, now).unwrap();
        assert!(logic.accept(event(1), now).is_err());
        assert!(log.borrow().deletes.is_empty());
        log.borrow_mut().close_errno = Some(libc::EINTR);
        let r = logic.finish(k, true);
        assert_eq!(r["closed"], false);
        assert_eq!(r["healthy"], false);
        assert_eq!(log.borrow().closes, 1);
        assert_eq!(r["deregisterResult"], "NOT_EXPOSED_BY_TOKIO");
    }
    #[test]
    fn drain_is_bounded_and_distinguishes_empty_from_delivery() {
        let now = Instant::now();
        let (k, log) = FakeKernel::new();
        let mut logic = Logic::new(calibration(now));
        log.borrow_mut()
            .events
            .push_back(Err(io::Error::from(io::ErrorKind::Interrupted)));
        log.borrow_mut().events.push_back(Ok(None));
        assert!(logic.read(&k, false).unwrap().is_none());
        let r = logic.finish(k, false);
        assert_eq!(r["readOnlyEintrRetries"], 1);
        assert_eq!(r["emptyDrainCount"], 1);
        assert_eq!(r["healthy"], true);
    }

    #[test]
    fn impossible_empty_blocking_read_fails_without_retrying() {
        let now = Instant::now();
        let (kernel, log) = FakeKernel::new();
        log.borrow_mut().events.push_back(Ok(None));
        // Bound the old loop so its wrong second read produces a fast RED.
        log.borrow_mut()
            .events
            .push_back(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
        let mut logic = Logic::new(calibration(now));
        assert!(block(&mut logic, &kernel, now + Duration::from_secs(1)).is_err());
        let receipt = logic.finish(kernel, false);
        assert_eq!(receipt["failureStage"], "blocking-empty");
        assert_eq!(receipt["emptyDrainCount"], 1);
        assert_eq!(
            log.borrow().events.len(),
            1,
            "must not retry an impossible empty blocking read"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "root-owned real native descriptor smoke; never part of pure fake suite"]
    fn native_blocking_one_shot_receipt_and_close_smoke() {
        let mut timer = BlockingTimer::new().unwrap();
        let deadline = Instant::now() + Duration::from_millis(2);
        timer.wait_until(deadline).unwrap();
        assert!(Instant::now() >= deadline);
        let r = timer.finish();
        assert_eq!(r["healthy"], true);
        assert_eq!(r["closed"], true);
        assert_eq!(r["deliveryCount"], 1);
    }
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "root-owned native nested-kqueue smoke; creates no additional task/thread"]
    async fn native_async_same_deadline_reuse_and_close_smoke() {
        let mut timer = AsyncTimer::new().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        // Actually poll the borrowing wait to Pending before cancellation.
        // A biased select with an immediately-ready first branch would never
        // poll it and would not exercise persistent native arm ownership.
        let mut first = Box::pin(timer.wait_until(deadline));
        std::future::poll_fn(|cx| match std::future::Future::poll(first.as_mut(), cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(result) => {
                panic!("native wait unexpectedly completed before cancellation: {result:?}")
            }
        })
        .await;
        drop(first);
        timer.wait_until(deadline).await.unwrap();
        timer.wait_until(deadline).await.unwrap();
        let r = timer.finish();
        assert_eq!(r["healthy"], true);
        assert_eq!(r["closed"], true);
        assert_eq!(r["deliveryCount"], 1);
        assert_eq!(r["registrationCount"], 1);
        assert_eq!(r["reusedDeadlineCount"], 2);
    }
}
