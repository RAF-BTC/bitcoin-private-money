//! A scripted JSON-RPC server on a local port, for answers and failures that a real node gives rarely.

use crate::rpc::Rpc;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

pub enum Reply {
    Result(Value),
    Error(i64, &'static str),
    /// Close the connection after reading the whole request, without an answer.
    Close,
    /// Answer, then close the connection as an idle timeout does.
    ResultThenClose(Value),
    /// Answer, then reset the connection.
    ResultThenReset(Value),
}

pub struct TestNode {
    pub rpc: Rpc,
    seen: Arc<Mutex<Vec<String>>>,
    closed: Arc<Mutex<u32>>,
}

impl TestNode {
    /// `reply` gets the method, its parameters and how many requests came before this one.
    pub fn start(reply: impl Fn(&str, &Value, usize) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let cookie =
            std::env::temp_dir().join(format!("pbit-btc-{}-{}", std::process::id(), &url[17..]));
        std::fs::write(&cookie, "__cookie__:x").unwrap();
        let rpc = Rpc::new(&url, &cookie).unwrap();
        std::fs::remove_file(&cookie).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(Mutex::new(0));
        let (log, count, reply) = (seen.clone(), closed.clone(), Arc::new(reply));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (log, count, reply) = (log.clone(), count.clone(), reply.clone());
                std::thread::spawn(move || {
                    serve(stream.unwrap(), &log, &*reply);
                    *count.lock().unwrap() += 1;
                });
            }
        });
        Self { rpc, seen, closed }
    }

    /// Methods of the complete requests received so far.
    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    /// Wait until the server has closed `n` connections.
    pub fn wait_closed(&self, n: u32) {
        while *self.closed.lock().unwrap() < n {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

fn serve(
    stream: TcpStream,
    log: &Mutex<Vec<String>>,
    reply: &dyn Fn(&str, &Value, usize) -> Reply,
) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    while let Some(request) = read_request(&mut reader) {
        let method = request["method"].as_str().unwrap().to_string();
        let before = {
            let mut l = log.lock().unwrap();
            l.push(method.clone());
            l.len() - 1
        };
        let (status, body, end) = match reply(&method, &request["params"], before) {
            Reply::Close => return,
            Reply::Error(code, message) => (
                500,
                json!({"result": null, "error": {"code": code, "message": message}}),
                false,
            ),
            Reply::Result(v) => (200, json!({"result": v, "error": null}), false),
            Reply::ResultThenClose(v) => (200, json!({"result": v, "error": null}), true),
            Reply::ResultThenReset(v) => {
                reset_on_close(&stream);
                (200, json!({"result": v, "error": null}), true)
            }
        };
        let body = body.to_string();
        write!(
            &stream,
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        if end {
            // a reset discards what the client has not read yet: let it take the answer first
            std::thread::sleep(std::time::Duration::from_millis(100));
            return;
        }
    }
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Option<Value> {
    let mut length = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let line = line.trim_end().to_ascii_lowercase();
        if let Some(n) = line.strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
        if line.is_empty() {
            break;
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

/// `SO_LINGER` with a zero timeout: closing the socket sends RST instead of FIN.
fn reset_on_close(stream: &TcpStream) {
    extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, value: *const [i32; 2], len: u32) -> i32;
    }
    let (level, name) = if cfg!(target_os = "macos") {
        (0xffff, 0x80)
    } else {
        (1, 13)
    };
    let linger = [1, 0];
    // SAFETY: the descriptor is open and `linger` is a `struct linger` of 8 bytes
    let r = unsafe { setsockopt(stream.as_raw_fd(), level, name, &linger, 8) };
    assert_eq!(r, 0);
}
