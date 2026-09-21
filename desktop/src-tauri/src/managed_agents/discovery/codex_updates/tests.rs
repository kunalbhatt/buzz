use super::*;

#[test]
fn detects_old_bundled_codex_even_when_adapter_passes_its_floor() {
    assert!(needs_update(Some((1, 10, 0)), Some((0, 147, 0)), None));
    assert!(!needs_update(Some((1, 10, 0)), Some((0, 153, 0)), None));
    assert!(needs_update(Some((1, 10, 0)), None, None));
}

#[test]
fn newer_stable_release_prompts_without_a_buzz_release() {
    assert!(needs_update(
        Some((1, 12, 0)),
        Some((0, 154, 0)),
        Some((1, 13, 0))
    ));
    for installed in [(1, 13, 0), (1, 14, 0)] {
        assert!(!needs_update(
            Some(installed),
            Some((0, 154, 0)),
            Some((1, 13, 0))
        ));
    }
}

#[test]
fn release_checks_are_throttled_and_retry_after_offline_failure() {
    let cache = Mutex::new(ReleaseCache::default());
    let now = Instant::now();
    refresh_with(|| None, &cache, now);
    assert_eq!(cache.lock().unwrap().latest, None);
    refresh_with(|| panic!("failure must be throttled"), &cache, now);
    refresh_with(|| Some((1, 12, 0)), &cache, now + RETRY_INTERVAL);
    let checked = now + RETRY_INTERVAL;
    assert_eq!(cache.lock().unwrap().latest, Some((1, 12, 0)));
    refresh_with(|| panic!("success must be throttled"), &cache, checked);
    refresh_with(|| None, &cache, checked + CHECK_INTERVAL);
    assert_eq!(cache.lock().unwrap().latest, Some((1, 12, 0)));
}

#[test]
fn registry_response_is_validated() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    for (status, body, expected) in [
        (
            "200 OK",
            r#"{"name":"@agentclientprotocol/codex-acp","version":"1.12.0"}"#,
            Some((1, 12, 0)),
        ),
        (
            "200 OK",
            r#"{"name":"@agentclientprotocol/codex-acp","version":"1.13.0-rc1"}"#,
            None,
        ),
        ("200 OK", r#"{"name":"other","version":"99.0.0"}"#, None),
        ("200 OK", "invalid JSON", None),
        ("503 Service Unavailable", "unavailable", None),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/latest", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 8192);
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        assert_eq!(fetch_latest(&url), expected);
        server.join().unwrap();
    }
}
