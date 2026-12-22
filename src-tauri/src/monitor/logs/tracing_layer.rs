use crate::model::LogLevel;
use tracing::field::{Field, Visit};
use tracing::Subscriber;
use tracing_subscriber::layer::{Context, Layer};

use super::{is_verbose_logging, LogRingBuffer, LogStream};

/// Captures Rust `tracing` events from NovaProxy subsystems into `LogRingBuffer` + persistent rolling disk logs.
pub struct NovaTracingLayer {
    ring: LogRingBuffer,
}

impl NovaTracingLayer {
    pub fn new(ring: LogRingBuffer) -> Self {
        Self { ring }
    }
}

#[derive(Default)]
struct TracingFieldVisitor {
    message: Option<String>,
    duration_ms: Option<u64>,
    extra: Vec<String>,
}

impl Visit for TracingFieldVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "duration_ms" {
            self.duration_ms = Some(value);
        } else {
            self.extra.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "duration_ms" && value >= 0 {
            self.duration_ms = Some(value as u64);
        } else {
            self.extra.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.extra.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{:?}", value));
        } else {
            self.extra.push(format!("{}={:?}", field.name(), value));
        }
    }
}

impl<S: Subscriber> Layer<S> for NovaTracingLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let target = meta.target();
        let is_ours = target.starts_with("novaproxy");
        let level = match *meta.level() {
            tracing::Level::ERROR => LogLevel::Error,
            tracing::Level::WARN => LogLevel::Warn,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::DEBUG => LogLevel::Debug,
            tracing::Level::TRACE => LogLevel::Trace,
        };

        let verbose = is_verbose_logging();
        if !verbose {
            // In normal mode keep noisy third-party crate logs and our own debug/trace diagnostics out of disk logs
            if (!is_ours && matches!(level, LogLevel::Info | LogLevel::Debug | LogLevel::Trace))
                || (is_ours && matches!(level, LogLevel::Debug | LogLevel::Trace))
            {
                return;
            }
        } else if !is_ours && !matches!(level, LogLevel::Warn | LogLevel::Error) {
            return;
        }

        let mut visitor = TracingFieldVisitor::default();
        event.record(&mut visitor);

        let short_source = target
            .strip_prefix("novaproxy_lib::")
            .or_else(|| target.strip_prefix("novaproxy::"))
            .unwrap_or(target)
            .to_string();

        let mut body = match (visitor.message, visitor.extra.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} | {}", visitor.extra.join(", ")),
            (None, false) => visitor.extra.join(", "),
            (None, true) => meta.name().to_string(),
        };
        if verbose && is_ours {
            if let Some(file) = meta.file() {
                if let Some(line) = meta.line() {
                    body.push_str(&format!(" @{file}:{line}"));
                } else {
                    body.push_str(&format!(" @{file}"));
                }
            }
        }

        self.ring.push_detailed(
            None,
            LogStream::App,
            level,
            Some(short_source),
            visitor.duration_ms,
            body,
        );
    }
}
