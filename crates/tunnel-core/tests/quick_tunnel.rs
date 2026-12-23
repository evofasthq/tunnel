//! The live quick tunnel lifecycle: a real local HTTP server, the real
//! `cloudflared` engine, a public trycloudflare URL, Live status, and Stop.
//!
//! Ignored by default: it reaches the network and takes a few seconds. Run:
//! `cargo test --test quick_tunnel -- --ignored --nocapture`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tunnel_core::{Endpoint, Engine, TunnelPhase};

/// A tiny local HTTP app answering 200 to every request.
fn start_http_app() -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local app");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    std::thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    (port, stop)
}

fn wait_for_phase(engine: &Engine, id: &str, want: TunnelPhase, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let state = engine.snapshot();
        if let Some(info) = state.iter().find(|t| t.id == id) {
            if info.phase == want {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

#[test]
#[ignore = "needs network: starts a real quick tunnel"]
fn quick_tunnel_goes_live_and_stops() {
    let (port, stop_app) = start_http_app();
    let engine = Engine::new(None);

    let id = engine.start_quick(Endpoint::v4(port)).expect("start quick tunnel");
    assert!(wait_for_phase(&engine, &id, TunnelPhase::Live, Duration::from_secs(40)),
        "tunnel did not go live: {:?}", engine.snapshot());
    let info = engine
        .snapshot()
        .into_iter()
        .find(|t| t.id == id)
        .expect("tunnel present");
    let url = info.url.clone().expect("public url");
    assert!(url.starts_with("https://") && url.ends_with(".trycloudflare.com"), "{url}");
    println!("LIVE URL: {url}");

    engine.stop(&id).expect("stop tunnel");
    let info = engine
        .snapshot()
        .into_iter()
        .find(|t| t.id == id)
        .expect("tunnel present");
    assert_eq!(info.phase, TunnelPhase::Stopped);

    stop_app.store(true, Ordering::Relaxed);
}
