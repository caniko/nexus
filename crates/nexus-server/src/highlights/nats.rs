use anyhow::{Context, Result, ensure};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use url::Url;

const STREAM: &str = "KV_nexus_public";
const SUBJECT: &str = "$KV.nexus_public";
const LOOPBACK_REQUIRED: &str = "NATS credentials over plaintext nats:// require a loopback peer";

pub(super) struct Client {
    host: String,
    port: u16,
    connect: Value,
    has_credentials: bool,
}

impl Client {
    pub fn new(url: &str) -> Result<Self> {
        let url = Url::parse(url).map_err(|_| anyhow::anyhow!("invalid snapshot NATS URL"))?;
        ensure!(
            url.scheme() == "nats"
                && matches!(url.path(), "" | "/")
                && url.query().is_none()
                && url.fragment().is_none(),
            "expected a nats:// URL without a path, query or fragment"
        );
        let host = url
            .host_str()
            .context("NATS URL requires a host")?
            .trim_matches(['[', ']']);
        let mut connect = json!({"name": "nexus-public", "verbose": false});
        let user = percent_decode_str(url.username()).decode_utf8()?;
        let has_credentials = !user.is_empty() || url.password().is_some();
        ensure!(
            !has_credentials || !host.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback()),
            LOOPBACK_REQUIRED
        );
        if let Some(password) = url.password() {
            ensure!(!user.is_empty(), "NATS password requires a username");
            connect["user"] = json!(user);
            connect["pass"] = json!(percent_decode_str(password).decode_utf8()?);
        } else if !user.is_empty() {
            connect["auth_token"] = json!(user);
        }
        Ok(Self {
            host: host.into(),
            port: url.port().unwrap_or(4222),
            connect,
            has_credentials,
        })
    }

    pub async fn publish(
        &self,
        objects: [(&str, &[u8]); 2],
        is_stale: &(impl Fn() -> bool + Sync),
    ) -> Result<()> {
        let mut connection = None;
        let mut first_error = None;
        for (name, bytes) in objects {
            ensure!(!is_stale(), "NATS snapshot publication superseded");
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                let mut wire = match connection.take() {
                    Some(wire) => wire,
                    None => self.connect().await?,
                };
                ensure!(!is_stale(), "NATS snapshot publication superseded");
                let ack = wire.request(&format!("{SUBJECT}.{name}"), bytes).await?;
                // A framed reply leaves the connection usable even if JetStream denied the write.
                connection = Some(wire);
                let ack: Value =
                    serde_json::from_slice(&ack).context("invalid JetStream acknowledgment")?;
                ensure!(
                    ack["error"].is_null()
                        && ack["stream"] == STREAM
                        && ack["seq"].as_u64().is_some_and(|seq| seq > 0),
                    "NATS rejected snapshot publication",
                );
                Ok(())
            })
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("NATS publication timed out")));
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn connect(&self) -> Result<Wire> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| anyhow::anyhow!("NATS inbox randomness unavailable"))?;
        let stream = TcpStream::connect((self.host.as_str(), self.port)).await?;
        ensure!(
            !self.has_credentials || stream.peer_addr()?.ip().is_loopback(),
            LOOPBACK_REQUIRED
        );
        let mut wire = Wire {
            io: BufReader::new(stream),
            inbox: format!("_INBOX.{}", hex::encode(random)),
        };
        let info = wire.line().await?;
        let info: Value =
            serde_json::from_str(info.strip_prefix("INFO ").context("expected NATS INFO")?)
                .context("invalid NATS INFO")?;
        ensure!(
            info["tls_required"] != true,
            "snapshot NATS sink does not support TLS"
        );
        wire.io
            .write_all(format!("CONNECT {}\r\nSUB {} 1\r\n", self.connect, wire.inbox).as_bytes())
            .await?;
        wire.ensure_bucket().await?;
        Ok(wire)
    }
}

struct Wire {
    io: BufReader<TcpStream>,
    inbox: String,
}

impl Wire {
    async fn line(&mut self) -> Result<String> {
        let mut line = Vec::new();
        (&mut self.io)
            .take(8192)
            .read_until(b'\n', &mut line)
            .await?;
        ensure!(
            line.ends_with(b"\r\n"),
            "missing or oversized NATS control line"
        );
        line.truncate(line.len() - 2);
        Ok(String::from_utf8(line)?)
    }

    async fn request(&mut self, subject: &str, body: &[u8]) -> Result<Vec<u8>> {
        self.io
            .write_all(format!("PUB {subject} {} {}\r\n", self.inbox, body.len()).as_bytes())
            .await?;
        self.io.write_all(body).await?;
        self.io.write_all(b"\r\n").await?;
        loop {
            let line = self.line().await?;
            if line == "PING" {
                self.io.write_all(b"PONG\r\n").await?;
                continue;
            }
            if line == "+OK" || line.starts_with("INFO ") {
                continue;
            }
            let mut words = line.split_ascii_whitespace();
            ensure!(
                words.next() == Some("MSG")
                    && words.next() == Some(self.inbox.as_str())
                    && words.next() == Some("1"),
                "unexpected NATS reply",
            );
            let size: usize = words.next().context("missing NATS reply size")?.parse()?;
            ensure!(
                words.next().is_none() && size <= 64 * 1024,
                "invalid NATS reply"
            );
            let mut bytes = vec![0; size + 2];
            self.io.read_exact(&mut bytes).await?;
            ensure!(bytes.ends_with(b"\r\n"), "unterminated NATS reply");
            bytes.truncate(size);
            return Ok(bytes);
        }
    }

    async fn request_json(&mut self, subject: &str, body: &[u8]) -> Result<Value> {
        serde_json::from_slice(&self.request(subject, body).await?)
            .context("invalid JetStream acknowledgment")
    }

    async fn ensure_bucket(&mut self) -> Result<()> {
        let info_subject = format!("$JS.API.STREAM.INFO.{STREAM}");
        let info = self.request_json(&info_subject, b"").await?;
        if bucket_exists(&info) {
            return Ok(());
        }
        ensure!(
            info["error"]["code"] == 404,
            "could not inspect NATS snapshot bucket"
        );
        let config = json!({
            "name": STREAM,
            "subjects": [format!("{SUBJECT}.>")],
            "max_msgs_per_subject": 1,
            "allow_rollup_hdrs": true,
            "deny_delete": true,
            "allow_direct": true,
            "discard": "new",
        });
        let created = self
            .request_json(
                &format!("$JS.API.STREAM.CREATE.{STREAM}"),
                &serde_json::to_vec(&config)?,
            )
            .await?;
        // Another publisher may have created the bucket between INFO and CREATE.
        ensure!(
            bucket_exists(&created) || bucket_exists(&self.request_json(&info_subject, b"").await?),
            "could not create NATS snapshot bucket",
        );
        Ok(())
    }
}

fn bucket_exists(reply: &Value) -> bool {
    reply["error"].is_null() && reply["config"]["name"] == STREAM
}
