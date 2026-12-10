//! Unmodified standard Tokio TCP auto-reconnecting client (zero mocks, zero wirebench dependency).

use std::io::Write;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

fn arg_u64(args: &[String], flag: &str, default: u64) -> u64 {
    args.windows(2)
        .find(|w| w[0] == flag)
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(default)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let target = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "10.0.0.2:8080".to_string());
    let interval_ms = arg_u64(&args, "--interval-ms", 120);
    let io_timeout_ms = arg_u64(&args, "--io-timeout-ms", 600);
    let payload_bytes = arg_u64(&args, "--payload-bytes", 0) as usize;

    let pad = "X".repeat(payload_bytes);
    let mut seq: u64 = 0;
    let mut connect_count: u64 = 0;
    let mut had_disconnect = false;

    loop {
        let connect_res = tokio::time::timeout(
            Duration::from_millis(io_timeout_ms.max(800)),
            TcpStream::connect(&target),
        )
        .await;

        let stream = match connect_res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                println!("CONNECT_ERR {e}");
                let _ = std::io::stdout().flush();
                tokio::time::sleep(Duration::from_millis(120)).await;
                continue;
            }
            Err(_) => {
                println!("CONNECT_TIMEOUT");
                let _ = std::io::stdout().flush();
                tokio::time::sleep(Duration::from_millis(120)).await;
                continue;
            }
        };

        let _ = stream.set_nodelay(true);
        connect_count += 1;
        if had_disconnect {
            println!("RECONNECTED count={connect_count}");
        } else {
            println!("CONNECTED count={connect_count}");
        }
        let _ = std::io::stdout().flush();

        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();

        loop {
            seq += 1;
            let msg = if pad.is_empty() {
                format!("seq={seq}\n")
            } else {
                format!("seq={seq} pad={pad}\n")
            };
            let t0 = Instant::now();
            let write_ok = tokio::time::timeout(
                Duration::from_millis(io_timeout_ms),
                writer.write_all(msg.as_bytes()),
            )
            .await;
            if !matches!(write_ok, Ok(Ok(()))) {
                println!("DISCONNECTED reason=write_failed seq={seq}");
                let _ = std::io::stdout().flush();
                had_disconnect = true;
                break;
            }

            let read_res = tokio::time::timeout(
                Duration::from_millis(io_timeout_ms),
                lines.next_line(),
            )
            .await;
            match read_res {
                Ok(Ok(Some(line))) => {
                    let rtt_ms = t0.elapsed().as_millis();
                    println!("PONG seq={seq} rtt_ms={rtt_ms} reply={line}");
                    let _ = std::io::stdout().flush();
                }
                Ok(Ok(None)) => {
                    println!("DISCONNECTED reason=eof seq={seq}");
                    let _ = std::io::stdout().flush();
                    had_disconnect = true;
                    break;
                }
                Ok(Err(e)) => {
                    println!("DISCONNECTED reason=read_err({e}) seq={seq}");
                    let _ = std::io::stdout().flush();
                    had_disconnect = true;
                    break;
                }
                Err(_) => {
                    println!("DISCONNECTED reason=timeout seq={seq}");
                    let _ = std::io::stdout().flush();
                    had_disconnect = true;
                    break;
                }
            }

            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
        }

        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}
