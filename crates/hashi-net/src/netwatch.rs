//! Surveillance des changements réseau (netlink via `if-addrs`) et détection de la reprise après veille.

use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetEvent {
    InterfacesChanged,
    Resumed { slept_secs: u64 },
}

/// Délai d'attente maximal entre deux contrôles de mise en veille.
const HEARTBEAT: Duration = Duration::from_secs(15);
/// Écart minimal entre horloges pour conclure à une mise en veille.
const SUSPEND_THRESHOLD: Duration = Duration::from_secs(5);

/// Décalage CLOCK_BOOTTIME − CLOCK_MONOTONIC : il augmente seulement pendant la veille.
fn suspend_offset() -> Duration {
    let ts = |id| {
        let t = clock_gettime(id);
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    ts(ClockId::Boottime).saturating_sub(ts(ClockId::Monotonic))
}

/// Durée de veille détectée entre deux mesures du décalage, s'il dépasse le seuil.
pub fn detect_suspend(previous: Duration, current: Duration) -> Option<Duration> {
    let slept = current.saturating_sub(previous);
    (slept >= SUSPEND_THRESHOLD).then_some(slept)
}

/// Lance la surveillance dans un fil dédié ; s'arrête quand le récepteur est fermé.
pub fn spawn() -> std::io::Result<mpsc::Receiver<NetEvent>> {
    let mut notifier = if_addrs::IfChangeNotifier::new()?;
    let (tx, rx) = mpsc::channel(16);
    std::thread::Builder::new()
        .name("hashi-netwatch".into())
        .spawn(move || {
            let mut offset = suspend_offset();
            loop {
                let changed = match notifier.wait(Some(HEARTBEAT)) {
                    Ok(changes) => !changes.is_empty(),
                    // Délai écoulé sans changement (comportement documenté d'if-addrs).
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        false
                    }
                    Err(e) => {
                        tracing::warn!("surveillance réseau : {e}");
                        std::thread::sleep(HEARTBEAT);
                        false
                    }
                };
                let now = suspend_offset();
                if let Some(slept) = detect_suspend(offset, now)
                    && tx
                        .blocking_send(NetEvent::Resumed {
                            slept_secs: slept.as_secs(),
                        })
                        .is_err()
                {
                    break;
                }
                offset = now;
                if (changed && tx.blocking_send(NetEvent::InterfacesChanged).is_err()) || tx.is_closed() {
                    break;
                }
            }
        })?;
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspend_detection_threshold() {
        let s = Duration::from_secs;
        assert_eq!(detect_suspend(s(10), s(10)), None);
        assert_eq!(detect_suspend(s(10), s(14)), None);
        assert_eq!(detect_suspend(s(10), s(3610)), Some(s(3600)));
        assert_eq!(detect_suspend(s(10), s(5)), None, "jamais négatif");
    }

    #[test]
    fn offset_is_readable() {
        // Sur une machine sans veille récente, le décalage est fini et stable à court terme.
        let a = suspend_offset();
        let b = suspend_offset();
        assert!(detect_suspend(a, b).is_none());
    }
}
