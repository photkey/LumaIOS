//! Zero-dependency `tracing::Subscriber` routing Rust transport logs directly to Android `logcat`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use tracing::field::{Field, Visit};
use tracing::{Event, Id, Level, Metadata, Subscriber};

unsafe extern "C" {
    fn __android_log_write(
        prio: i32,
        tag: *const core::ffi::c_char,
        text: *const core::ffi::c_char,
    ) -> i32;
}

const TAG: &[u8] = b"luma_net\0";

const ANDROID_LOG_VERBOSE: i32 = 2;
const ANDROID_LOG_DEBUG: i32 = 3;
const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_WARN: i32 = 5;
const ANDROID_LOG_ERROR: i32 = 6;

pub(crate) struct AndroidLogcatSubscriber {
    next_span_id: AtomicU64,
}

impl AndroidLogcatSubscriber {
    pub const fn new() -> Self {
        Self {
            next_span_id: AtomicU64::new(1),
        }
    }
}

pub(crate) fn init_once() {
    let _ = tracing::subscriber::set_global_default(AndroidLogcatSubscriber::new());
}

struct LineVisitor {
    buf: String,
}

impl LineVisitor {
    fn new(target: &str) -> Self {
        let mut buf = String::with_capacity(256);
        let _ = write!(buf, "[{target}]");
        Self { buf }
    }

    fn push_kv(&mut self, field: &Field, val: impl std::fmt::Display) {
        if field.name() == "message" {
            let _ = write!(self.buf, " {val}");
        } else {
            let _ = write!(self.buf, " {}={val}", field.name());
        }
    }
}

impl Visit for LineVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.buf, " {value:?}");
        } else {
            let _ = write!(self.buf, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_kv(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_kv(field, value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_kv(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_kv(field, value);
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push_kv(field, value);
    }
}

impl Subscriber for AndroidLogcatSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let level = *metadata.level();
        let target = metadata.target();
        if target.starts_with("luma") {
            level <= Level::INFO
        } else {
            level <= Level::WARN
        }
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> Id {
        Id::from_u64(self.next_span_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        if !self.enabled(meta) {
            return;
        }
        let prio = match *meta.level() {
            Level::ERROR => ANDROID_LOG_ERROR,
            Level::WARN => ANDROID_LOG_WARN,
            Level::INFO => ANDROID_LOG_INFO,
            Level::DEBUG => ANDROID_LOG_DEBUG,
            Level::TRACE => ANDROID_LOG_VERBOSE,
        };
        let mut visitor = LineVisitor::new(meta.target());
        event.record(&mut visitor);
        let mut bytes = visitor.buf.into_bytes();
        for b in &mut bytes {
            if *b == 0 {
                *b = b'?';
            }
        }
        bytes.push(0);
        // SAFETY: `TAG` and `bytes` are valid null-terminated C strings for the duration of the call.
        unsafe {
            __android_log_write(prio, TAG.as_ptr().cast(), bytes.as_ptr().cast());
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}
