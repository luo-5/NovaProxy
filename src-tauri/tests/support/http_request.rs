//! Consume the complete request before replying. Closing a Winsock socket with
//! unread request bytes can reset the connection before the response arrives.
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

pub async fn read(stream: &mut tokio::net::TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let mut len = 0;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                len = value.trim().parse().expect("test request length");
            }
        }
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    Ok((line, body))
}
