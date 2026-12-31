use super::{HAPPY_EYEBALLS_THIRD_GROUP_DELAY_MS, race_attempts};
use std::{io, time::Duration};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn secondary_refusal_preserves_primary_without_starting_another_attempt() {
    for indices in [&[7, 2][..], &[7, 2, 5][..]] {
        let refused = Notify::new();
        let race = race_attempts(indices, |index, racer| {
            assert!(matches!((index, racer), (7, false) | (2, true)));
            let refused = &refused;
            async move {
                if index == 2 {
                    refused.notify_one();
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                refused.notified().await;
                if indices.len() == 3 {
                    // Keep the primary live past the normal third-attempt deadline.
                    sleep(Duration::from_millis(
                        HAPPY_EYEBALLS_THIRD_GROUP_DELAY_MS + 50,
                    ))
                    .await;
                }
                Ok(index)
            }
        });
        let (result, launched) = timeout(LIMIT, race).await.expect("primary stalled");
        assert_eq!(result.unwrap(), 7);
        assert_eq!(launched, [7, 2]);
    }
}

#[tokio::test]
async fn refusal_preserves_an_already_running_third_attempt() {
    let third_started = Notify::new();
    let refused = Notify::new();
    let race = race_attempts(&[7, 2, 5], |index, racer| {
        let (third_started, refused) = (&third_started, &refused);
        async move {
            match (index, racer) {
                (7, false) => std::future::pending().await,
                (2, true) => {
                    third_started.notified().await;
                    refused.notify_one();
                    Err(io::ErrorKind::ConnectionRefused.into())
                }
                (5, true) => {
                    third_started.notify_one();
                    refused.notified().await;
                    Ok(index)
                }
                _ => panic!("unexpected attempt {index}, racer={racer}"),
            }
        }
    });
    let (result, launched) = timeout(LIMIT, race).await.expect("third attempt stalled");
    assert_eq!(result.unwrap(), 5);
    assert_eq!(launched, [7, 2, 5]);
}

#[tokio::test]
async fn immediate_primary_refusal_stops_before_any_secondary_attempt() {
    let race = race_attempts(&[7, 2, 5], |index, racer| {
        assert_eq!((index, racer), (7, false));
        std::future::ready(Err::<(), _>(io::ErrorKind::ConnectionRefused.into()))
    });
    let (result, launched) = timeout(LIMIT, race).await.expect("primary stalled");
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(launched, [7]);
}
