use crate::core::state::{BgOpResult, WakeupSlot};
use crate::net::ClientEvent;
use cescord_proto::ControlServerFrame;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc};

pub const CLIENT_EVENT_PRIO_CAP: usize = 64;
pub const CLIENT_EVENT_DATA_CAP: usize = 256;
pub const CLIENT_EVENT_BYTE_BUDGET: usize = 16 * 1024 * 1024;
pub const CLIENT_EVENT_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(10);

pub const BG_OP_UI_CAP: usize = 256;
pub const BG_OP_WORKER_CAP: usize = 128;
pub const BG_OP_BYTE_BUDGET: usize = 16 * 1024 * 1024;
pub const BG_OP_WORKER_TIMEOUT: Duration = Duration::from_secs(15);

struct ByteBudgetInner {
    max_bytes: usize,
    queued_bytes: Mutex<usize>,
    cvar: Condvar,
    notify: Notify,
}

#[derive(Clone)]
pub struct ByteBudget {
    inner: Arc<ByteBudgetInner>,
}

pub struct BytePermit {
    inner: Arc<ByteBudgetInner>,
    bytes: usize,
}

impl std::fmt::Debug for BytePermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BytePermit")
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Drop for BytePermit {
    fn drop(&mut self) {
        if let Ok(mut queued) = self.inner.queued_bytes.lock() {
            *queued = queued.saturating_sub(self.bytes);
        }
        self.inner.notify.notify_waiters();
        self.inner.cvar.notify_all();
    }
}

impl ByteBudget {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(ByteBudgetInner {
                max_bytes,
                queued_bytes: Mutex::new(0),
                cvar: Condvar::new(),
                notify: Notify::new(),
            }),
        }
    }

    pub fn queued_bytes(&self) -> usize {
        self.inner.queued_bytes.lock().map(|g| *g).unwrap_or(0)
    }

    /// Lone-item allowance mirrors server `OutboundTx`: a single valid payload above
    /// `max_bytes` is admitted when the queue is empty so it can never self-deadlock.
    pub fn try_acquire(&self, bytes: usize) -> Option<BytePermit> {
        let mut queued = self.inner.queued_bytes.lock().ok()?;
        let next = queued.saturating_add(bytes);
        if *queued > 0 && next > self.inner.max_bytes {
            return None;
        }
        *queued = next;
        Some(BytePermit {
            inner: Arc::clone(&self.inner),
            bytes,
        })
    }

    pub async fn acquire(&self, bytes: usize) -> BytePermit {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(permit) = self.try_acquire(bytes) {
                return permit;
            }
            notified.await;
        }
    }

    pub fn acquire_blocking_until(&self, bytes: usize, deadline: Instant) -> Option<BytePermit> {
        let mut queued = self.inner.queued_bytes.lock().ok()?;
        loop {
            let next = queued.saturating_add(bytes);
            if *queued == 0 || next <= self.inner.max_bytes {
                *queued = next;
                return Some(BytePermit {
                    inner: Arc::clone(&self.inner),
                    bytes,
                });
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (next_guard, _) = self.inner.cvar.wait_timeout(queued, deadline - now).ok()?;
            queued = next_guard;
        }
    }
}

#[derive(Debug)]
pub struct QueuedClientEvent {
    pub event: ClientEvent,
    _permit: BytePermit,
}

/// Bounded, byte-budgeted event channel with a dedicated priority FIFO lane for lifecycle
/// and terminal events (`SessionContext -> Connected -> AuthOk`, `AuthError`, `Kicked`, `Disconnected`).
#[derive(Clone)]
pub struct ClientEventSender {
    prio_tx: mpsc::Sender<ClientEvent>,
    data_tx: mpsc::Sender<QueuedClientEvent>,
    data_budget: ByteBudget,
}

pub struct ClientEventReceiver {
    prio_rx: mpsc::Receiver<ClientEvent>,
    data_rx: mpsc::Receiver<QueuedClientEvent>,
}

pub fn client_event_channel() -> (ClientEventSender, ClientEventReceiver) {
    let (prio_tx, prio_rx) = mpsc::channel(CLIENT_EVENT_PRIO_CAP);
    let (data_tx, data_rx) = mpsc::channel(CLIENT_EVENT_DATA_CAP);
    let data_budget = ByteBudget::new(CLIENT_EVENT_BYTE_BUDGET);
    (
        ClientEventSender {
            prio_tx,
            data_tx,
            data_budget,
        },
        ClientEventReceiver { prio_rx, data_rx },
    )
}

pub fn is_priority_server_frame(frame: &ControlServerFrame) -> bool {
    matches!(frame, ControlServerFrame::Kicked(_))
}

impl ClientEventSender {
    pub fn queued_data_bytes(&self) -> usize {
        self.data_budget.queued_bytes()
    }

    pub fn send_priority(&self, ev: ClientEvent) -> bool {
        self.prio_tx.try_send(ev).is_ok()
    }

    pub fn send_lossy(&self, ev: ClientEvent) {
        let _ = self.data_tx.try_send(QueuedClientEvent {
            event: ev,
            _permit: BytePermit {
                inner: Arc::clone(&self.data_budget.inner),
                bytes: 0,
            },
        });
    }

    pub fn try_send_data(&self, ev: ClientEvent, approx_bytes: usize) -> Result<(), &'static str> {
        let bytes = approx_bytes.max(1);
        let permit = self
            .data_budget
            .try_acquire(bytes)
            .ok_or("client event byte budget full")?;
        self.data_tx
            .try_send(QueuedClientEvent {
                event: ev,
                _permit: permit,
            })
            .map_err(|_| "client event data queue full or closed")
    }

    pub async fn send_data_bounded(
        &self,
        ev: ClientEvent,
        approx_bytes: usize,
        wakeup: &Option<WakeupSlot>,
    ) -> Result<(), &'static str> {
        let bytes = approx_bytes.max(1);
        let permit = self.data_budget.acquire(bytes).await;
        self.data_tx
            .send(QueuedClientEvent {
                event: ev,
                _permit: permit,
            })
            .await
            .map_err(|_| "client event receiver closed")?;
        if let Some(w) = wakeup {
            crate::notify_wakeup_slot(w);
        }
        Ok(())
    }
}

impl ClientEventReceiver {
    pub fn try_recv(&mut self) -> Result<ClientEvent, mpsc::error::TryRecvError> {
        match self.prio_rx.try_recv() {
            Ok(ev) => Ok(ev),
            Err(mpsc::error::TryRecvError::Empty) => self.data_rx.try_recv().map(|q| q.event),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                self.data_rx.try_recv().map(|q| q.event)
            }
        }
    }

    pub async fn recv(&mut self) -> Option<ClientEvent> {
        tokio::select! {
            biased;
            p = self.prio_rx.recv() => match p {
                Some(ev) => Some(ev),
                None => self.data_rx.recv().await.map(|q| q.event),
            },
            d = self.data_rx.recv() => match d {
                Some(q) => Some(q.event),
                None => self.prio_rx.recv().await,
            },
        }
    }
}

pub struct QueuedBgOp {
    pub op: BgOpResult,
    _permit: BytePermit,
}

/// Bounded background-result channel separating non-blocking UI-thread posts from byte-budgeted
/// worker posts so the UI thread can never deadlock against a full worker queue.
#[derive(Clone)]
pub struct BgOpSender {
    ui_tx: mpsc::Sender<BgOpResult>,
    worker_tx: mpsc::Sender<QueuedBgOp>,
    worker_budget: ByteBudget,
}

pub struct BgOpReceiver {
    ui_rx: mpsc::Receiver<BgOpResult>,
    worker_rx: mpsc::Receiver<QueuedBgOp>,
}

pub fn bg_op_channel() -> (BgOpSender, BgOpReceiver) {
    let (ui_tx, ui_rx) = mpsc::channel(BG_OP_UI_CAP);
    let (worker_tx, worker_rx) = mpsc::channel(BG_OP_WORKER_CAP);
    let worker_budget = ByteBudget::new(BG_OP_BYTE_BUDGET);
    (
        BgOpSender {
            ui_tx,
            worker_tx,
            worker_budget,
        },
        BgOpReceiver { ui_rx, worker_rx },
    )
}

pub fn bg_op_approx_bytes(op: &BgOpResult) -> usize {
    match op {
        BgOpResult::PreparedUpload { cipher_bytes, .. } => cipher_bytes.len().max(256),
        BgOpResult::AttachmentDecrypted {
            plain_bytes,
            decoded_image,
            ..
        } => plain_bytes
            .len()
            .saturating_add(decoded_image.as_ref().map_or(0, |i| i.rgba.len()))
            .max(256),
        BgOpResult::ImageDecoded(img) => img.rgba.len().max(256),
        BgOpResult::HistoryBatchDecrypted { items, .. } => items
            .iter()
            .map(|it| it.msg.body.len().saturating_add(256))
            .sum::<usize>()
            .max(256),
        BgOpResult::EpochProposalReady { .. } => 256 * 1024,
        _ => 256,
    }
}

impl BgOpSender {
    pub fn queued_worker_bytes(&self) -> usize {
        self.worker_budget.queued_bytes()
    }

    /// Strictly non-blocking send for callers executing on the `egui` UI thread.
    pub fn send_ui(&self, op: BgOpResult) -> bool {
        self.ui_tx.try_send(op).is_ok()
    }

    pub async fn send_worker_async(&self, op: BgOpResult) -> Result<(), &'static str> {
        let bytes = bg_op_approx_bytes(&op);
        let fut = async {
            let permit = self.worker_budget.acquire(bytes).await;
            self.worker_tx
                .send(QueuedBgOp {
                    op,
                    _permit: permit,
                })
                .await
                .map_err(|_| "bg_op receiver closed")
        };
        tokio::time::timeout(BG_OP_WORKER_TIMEOUT, fut)
            .await
            .map_err(|_| "bg_op worker queue timed out")?
    }

    /// Bounded send safe to call inside `tokio::task::spawn_blocking` (never nests `block_on`).
    pub fn send_worker_blocking(&self, op: BgOpResult) -> Result<(), &'static str> {
        let bytes = bg_op_approx_bytes(&op);
        let deadline = Instant::now() + BG_OP_WORKER_TIMEOUT;
        let permit = self
            .worker_budget
            .acquire_blocking_until(bytes, deadline)
            .ok_or("bg_op worker byte budget timed out")?;
        let mut pending = QueuedBgOp {
            op,
            _permit: permit,
        };
        loop {
            match self.worker_tx.try_send(pending) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err("bg_op receiver closed");
                }
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        return Err("bg_op worker queue timed out");
                    }
                    pending = returned;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}

impl BgOpReceiver {
    pub fn try_recv(&mut self) -> Result<BgOpResult, mpsc::error::TryRecvError> {
        match self.ui_rx.try_recv() {
            Ok(op) => Ok(op),
            Err(mpsc::error::TryRecvError::Empty) => self.worker_rx.try_recv().map(|q| q.op),
            Err(mpsc::error::TryRecvError::Disconnected) => self.worker_rx.try_recv().map(|q| q.op),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_budget_allows_single_oversized_item_when_empty_and_blocks_second() {
        let budget = ByteBudget::new(1024);
        let p1 = budget
            .try_acquire(4096)
            .expect("lone item above budget must succeed when empty");
        assert_eq!(budget.queued_bytes(), 4096);
        assert!(budget.try_acquire(1).is_none());
        drop(p1);
        assert_eq!(budget.queued_bytes(), 0);
        assert!(budget.try_acquire(512).is_some());
    }

    #[test]
    fn client_event_receiver_drains_priority_before_data() {
        let (tx, mut rx) = client_event_channel();
        assert!(tx.try_send_data(ClientEvent::LatencyMs(12), 256).is_ok());
        assert!(tx.send_priority(ClientEvent::Disconnected("kick".into())));
        assert!(matches!(rx.try_recv(), Ok(ClientEvent::Disconnected(_))));
        assert!(matches!(rx.try_recv(), Ok(ClientEvent::LatencyMs(12))));
    }
}
