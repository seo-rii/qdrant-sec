//! The adapter refuses to operate against a server outside the supported version range.
//! Uses a tiny in-process HTTP stub, so it needs no Qdrant.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use sec_protocol::ErrorCode;
use sec_qdrant_adapter::{QdrantClient, QdrantConfig};

/// Serves `GET /` with `version`; counts every other request.
async fn stub(version: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let others = Arc::new(AtomicUsize::new(0));
    let counter = others.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let body = if head.starts_with("GET / ") {
                    format!(
                        r#"{{"title":"qdrant - vector search engine","version":"{version}","commit":"0000"}}"#
                    )
                } else {
                    counter.fetch_add(1, Ordering::SeqCst);
                    r#"{"result":{"exists":true},"status":"ok","time":0.0}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), others)
}

#[tokio::test]
async fn unsupported_versions_are_refused() {
    for version in ["1.21.0", "1.19.3", "2.20.0", "1.20", "garbage"] {
        let (url, others) = stub(version).await;
        let client = QdrantClient::new(QdrantConfig::new(url.clone(), Some("k".into()))).unwrap();
        let observed = client.server_version().await.unwrap();
        assert_eq!(observed.version, version);
        assert_eq!(observed.commit.as_deref(), Some("0000"));
        let err = client.collection_exists("c").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable, "{version}");
        assert_eq!(err.message, "unsupported qdrant server version");
        assert_eq!(
            client.count_points("c").await.unwrap_err().code,
            ErrorCode::Unavailable
        );
        assert!(client.verified_version().is_none());
        assert_eq!(
            others.load(Ordering::SeqCst),
            0,
            "no data request may reach {version}"
        );
        assert!(
            QdrantClient::connect(QdrantConfig::new(url, None))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn supported_patch_versions_are_accepted() {
    let (url, others) = stub("1.20.9").await;
    let client = QdrantClient::connect(QdrantConfig::new(url, None))
        .await
        .unwrap();
    assert_eq!(client.verified_version().unwrap().version, "1.20.9");
    assert!(client.collection_exists("c").await.unwrap());
    assert_eq!(others.load(Ordering::SeqCst), 1);
}
