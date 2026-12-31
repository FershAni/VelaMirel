//! Network identity, clock invalidation and screen state must not displace
//! each other. Each watch retains one update, even while startup is suspended.

use super::AwgControlEvent;
use tokio::sync::watch;

pub(super) struct Sender {
    network: watch::Sender<String>,
    clock: watch::Sender<()>,
    screen: watch::Sender<bool>,
}

pub(super) struct Receiver {
    network: watch::Receiver<String>,
    clock: watch::Receiver<()>,
    screen: watch::Receiver<bool>,
}

pub(super) fn channel(screen_on: bool) -> (Sender, Receiver) {
    let (network, network_rx) = watch::channel(String::new());
    let (clock, clock_rx) = watch::channel(());
    let (screen, screen_rx) = watch::channel(screen_on);
    (
        Sender {
            network,
            clock,
            screen,
        },
        Receiver {
            network: network_rx,
            clock: clock_rx,
            screen: screen_rx,
        },
    )
}

impl Sender {
    pub(super) fn send(&self, event: AwgControlEvent) {
        match event {
            AwgControlEvent::Handover { network_key } => {
                // Even a repeated key invalidates the old physical socket.
                self.network.send_replace(network_key);
            }
            AwgControlEvent::ClockChanged => self.clock.send_replace(()),
            AwgControlEvent::ScreenState { screen_on } => {
                self.screen.send_replace(screen_on);
            }
        }
    }
}

impl Receiver {
    pub(super) fn screen_on(&self) -> bool {
        *self.screen.borrow()
    }

    pub(super) async fn recv(&mut self) -> Option<AwgControlEvent> {
        // changed() is cancellation-safe. Consume only the winning update;
        // borrow_and_update includes writes racing the wakeup. No guard is
        // retained across an await or returned to the caller.
        tokio::select! {
            biased;
            Ok(()) = self.network.changed() => Some(AwgControlEvent::Handover {
                network_key: self.network.borrow_and_update().clone(),
            }),
            Ok(()) = self.clock.changed() => Some(AwgControlEvent::ClockChanged),
            Ok(()) = self.screen.changed() => Some(AwgControlEvent::ScreenState {
                screen_on: *self.screen.borrow_and_update(),
            }),
            else => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AwgControlEvent::{ClockChanged, Handover, ScreenState};

    #[tokio::test]
    async fn burst_preserves_latest_network_screen_and_clock_on_close() {
        let (tx, mut rx) = channel(false);
        for i in 0..1024 {
            tx.send(ScreenState {
                screen_on: i % 2 == 0,
            });
        }
        tx.send(Handover {
            network_key: "old".into(),
        });
        tx.send(ClockChanged);
        tx.send(Handover {
            network_key: "new".into(),
        });
        tx.send(ScreenState { screen_on: true });
        drop(tx);

        assert!(matches!(rx.recv().await, Some(Handover { network_key }) if network_key == "new"));
        assert!(rx.screen_on());
        assert!(matches!(rx.recv().await, Some(ClockChanged)));
        assert!(matches!(
            rx.recv().await,
            Some(ScreenState { screen_on: true })
        ));
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn cancelled_receive_still_observes_repeated_handover() {
        let (tx, mut rx) = channel(true);
        for _ in 0..2 {
            tokio::select! {
                biased;
                _ = rx.recv() => panic!("unexpected update"),
                () = std::future::ready(()) => {}
            }
            tx.send(Handover {
                network_key: "same".into(),
            });
            tokio::select! {
                biased;
                event = rx.recv() => assert!(matches!(event, Some(Handover { network_key }) if network_key == "same")),
                () = std::future::ready(()) => panic!("handover lost"),
            }
        }
    }
}
