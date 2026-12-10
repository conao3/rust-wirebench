//! Unmodified standard Tokio TCP echo server (zero mocks, zero wirebench dependency).

use std::io::Write;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let bind_addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());

    let listener = TcpListener::bind(&bind_addr).await?;
    println!("LISTENING {bind_addr}");
    let _ = std::io::stdout().flush();

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        println!("ACCEPTED peer={peer}");
        let _ = std::io::stdout().flush();

        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply = format!("PONG {line} peer={peer}\n");
                if writer.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
            println!("CLOSED peer={peer}");
            let _ = std::io::stdout().flush();
        });
    }
}
