//! A peer, or a server in front of it, that answers the WebSocket
//! handshake and refuses is `Error::PeerRefused`, with the HTTP status; one
//! that fails with a status of 500 or more, or that nothing answers for, is
//! `Error::Connection`. Everything runs on the loopback host.
#![cfg(feature = "server")]

use frasil::{Device, Error, Options, Storage};
use std::io::{Read, Write};
use std::net::TcpListener;

/// A server on the loopback host that answers every request with
/// `status` and no upgrade, and its origin.
fn answering(status: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = [0; 4096];
            let _ = stream.read(&mut request);
            let answer =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    origin
}

async fn device() -> Device {
    let options = Options::new();
    // With a relay named, connecting asks the peer for no discovery
    // document.
    #[cfg(feature = "iroh")]
    let options = options.relay("https://relay.example");
    Device::open_with(Storage::Memory, &[61; 32], options)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_handshake_answered_with_a_client_error_is_a_refusal_with_its_status() {
    let device = device().await;
    for (status, number) in [
        ("401 Unauthorized", 401),
        ("403 Forbidden", 403),
        ("429 Too Many Requests", 429),
    ] {
        let error = device.connect(&answering(status)).await.unwrap_err();
        assert_eq!(error.code(), "peer_refused", "{error}");
        assert_eq!(error.peer_status(), Some(number), "{error}");
        assert_eq!(error.peer_code(), None);
        assert!(error.to_string().contains(&number.to_string()), "{error}");
        assert!(matches!(error, Error::PeerRefused(_)));
    }
    device.close().await.unwrap();
}

#[tokio::test]
async fn a_handshake_answered_with_a_server_error_is_a_connection_that_failed() {
    let device = device().await;
    let error = device
        .connect(&answering("503 Service Unavailable"))
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Connection(_)), "{error:?}");
    assert_eq!(error.peer_status(), None);
    // And nothing at all answers on a port nobody listens on.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://127.0.0.1:{}", closed.local_addr().unwrap().port());
    drop(closed);
    let error = device.connect(&origin).await.unwrap_err();
    assert!(matches!(error, Error::Connection(_)), "{error:?}");
    device.close().await.unwrap();
}

/// A connection that dials until it can goes on dialing after a refused
/// handshake, and `connect` on it answers with that attempt's refusal, or
/// with the failure of one no refusal answered.
#[tokio::test]
async fn connecting_on_a_connection_that_dials_hears_the_last_attempt() {
    let device = device().await;
    let refusing = answering("401 Unauthorized");
    let dialing = device.connect_when_reachable(&refusing).await.unwrap();
    let error = device.connect(&refusing).await.unwrap_err();
    assert_eq!(error.peer_status(), Some(401), "{error}");
    assert_eq!(
        error.to_string(),
        "the peer refused: HTTP error: 401 Unauthorized"
    );
    let status = dialing.status();
    assert!(status.reconnecting && status.closed.is_none(), "{status:?}");
    assert_eq!(status.closed_code, None);

    let failing = answering("503 Service Unavailable");
    device.connect_when_reachable(&failing).await.unwrap();
    let error = device.connect(&failing).await.unwrap_err();
    assert_eq!(
        error,
        Error::Connection("HTTP error: 503 Service Unavailable".into())
    );
    device.close().await.unwrap();
}
