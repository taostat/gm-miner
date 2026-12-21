#![expect(
    clippy::expect_used,
    reason = "fixed test logging setup must fail hard when its assumptions break"
)]

use std::io;

thread_local! {
    static THREAD_LOG: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A `#[tokio::test]` reads only the log bytes written on its thread.
struct ThreadLog;

impl io::Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        THREAD_LOG.with(|log| log.borrow_mut().extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn install_thread_log() {
    // A process-wide subscriber avoids callsite-interest races between tests
    // that install scoped defaults and parallel tests with no subscriber.
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(|| ThreadLog)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other global subscriber in this test binary");
    });
}

pub(crate) async fn capture_log<T>(future: impl std::future::Future<Output = T>) -> (T, String) {
    install_thread_log();
    THREAD_LOG.with(|log| log.borrow_mut().clear());
    let output = future.await;
    let bytes = THREAD_LOG.with(|log| std::mem::take(&mut *log.borrow_mut()));
    (output, String::from_utf8(bytes).expect("UTF-8 log"))
}
