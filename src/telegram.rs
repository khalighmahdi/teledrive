//! Telegram MTProto layer (grammers). Direct connection to Telegram,
//! no middleman. Session is stored encrypted with the master key.
//! Storage = one private channel owned by the user; only encrypted
//! blobs with opaque names are uploaded. FloodWait is respected with
//! backoff; an optional upload cap reduces account-restriction risk.
#![cfg(feature = "telegram")]
use crate::store::{Config, Drive, Op, Res};
use grammers_client::session::Session;
use grammers_client::types::{Chat, Downloadable, InputMessage};
use grammers_client::{Client, Config as TgConfig, SignInError};
use grammers_tl_types as tl;
use std::path::PathBuf;
use std::time::Duration;

pub const INDEX_MARKER: &str = "tdv-index-v1";

fn flood_wait_secs(msg: &str) -> Option<u64> {
    // Telegram RPC errors look like FLOOD_WAIT_42
    let i = msg.find("FLOOD_WAIT_")? + "FLOOD_WAIT_".len();
    msg[i..].chars().take_while(|c| c.is_ascii_digit())
        .collect::<String>().parse().ok()
}

pub struct Tg {
    pub client: Client,
    pub channel: grammers_client::types::chat::PackedChat,
}

impl Tg {
    pub async fn connect(drive: &Drive) -> Res<Client> {
        let cfg = drive.config.as_ref()
            .ok_or("Telegram not configured — run: teledrive login")?;
        let session = match drive.load_session() {
            Some(bytes) => Session::load(&bytes).map_err(|e| format!("session load: {e:?}"))?,
            None => Session::new(),
        };
        let client = Client::connect(TgConfig {
            session,
            api_id: cfg.api_id,
            api_hash: cfg.api_hash.clone(),
            params: Default::default(),
        }).await.map_err(|e| format!("connect: {e}"))?;
        Ok(client)
    }

    fn save_session(drive: &Drive, client: &Client) -> Res<()> {
        drive.save_session(&client.session().save())
    }

    /// Interactive login: phone -> code -> optional 2FA password.
    /// `prompt` is supplied by CLI so this stays testable / GUI-reusable.
    pub async fn login(
        drive: &mut Drive,
        api_id: i32,
        api_hash: String,
        phone: &str,
        mut prompt: impl FnMut(&str) -> String,
    ) -> Res<String> {
        drive.config = Some(Config {
            api_id, api_hash,
            channel_packed_hex: drive.config.as_ref().and_then(|c| c.channel_packed_hex.clone()),
            index_msg_id: drive.config.as_ref().and_then(|c| c.index_msg_id),
            upload_cap_kbps: drive.config.as_ref().map(|c| c.upload_cap_kbps).unwrap_or(0),
            device_id: drive.index.device_id.clone(),
        });
        drive.save_config()?;
        let client = Self::connect(drive).await?;
        if !client.is_authorized().await.map_err(|e| e.to_string())? {
            let token = client.request_login_code(phone).await
                .map_err(|e| format!("request code: {e}"))?;
            let code = prompt("Login code: ");
            match client.sign_in(&token, code.trim()).await {
                Ok(_) => {}
                Err(SignInError::PasswordRequired(tok)) => {
                    let hint = tok.hint().unwrap_or("");
                    let pw = prompt(&format!("2FA password (hint: {hint}): "));
                    client.check_password(tok, pw.trim()).await
                        .map_err(|e| format!("2FA: {e}"))?;
                }
                Err(e) => return Err(format!("sign in: {e}")),
            }
        }
        Self::save_session(drive, &client)?;
        let me = client.get_me().await.map_err(|e| e.to_string())?;
        let name = me.first_name().to_string();
        // ensure private storage channel
        if drive.config.as_ref().and_then(|c| c.channel_packed_hex.clone()).is_none() {
            let packed = Self::create_channel(&client).await?;
            if let Some(c) = &mut drive.config {
                c.channel_packed_hex = Some(hex(&packed.to_bytes()));
            }
            drive.save_config()?;
            Self::save_session(drive, &client)?;
        }
        Ok(name)
    }

    async fn create_channel(
        client: &Client,
    ) -> Res<grammers_client::types::chat::PackedChat> {
        let updates = client.invoke(&tl::functions::channels::CreateChannel {
            broadcast: true,
            megagroup: false,
            for_import: false,
            forum: false,
            title: "TeleDrive Storage".into(),
            about: "Encrypted personal storage (TeleDrive). Do not delete.".into(),
            geo_point: None,
            address: None,
            ttl_period: None,
        }).await.map_err(|e| format!("create channel: {e}"))?;
        // extract the new channel from updates
        let chats = match &updates {
            tl::enums::Updates::Updates(u) => &u.chats,
            tl::enums::Updates::Combined(u) => &u.chats,
            _ => return Err("unexpected updates from createChannel".into()),
        };
        for chat in chats {
            if let tl::enums::Chat::Channel(c) = chat {
                let packed = grammers_client::types::chat::PackedChat::from_bytes(
                    &packed_channel_bytes(c.id, c.access_hash.unwrap_or(0))).map_err(|e| format!("{e:?}"))?;
                return Ok(packed);
            }
        }
        Err("channel not found in createChannel response".into())
    }

    pub async fn open(drive: &Drive) -> Res<Self> {
        let client = Self::connect(drive).await?;
        if !client.is_authorized().await.map_err(|e| e.to_string())? {
            return Err("not logged in — run: teledrive login".into());
        }
        let hexs = drive.config.as_ref()
            .and_then(|c| c.channel_packed_hex.clone())
            .ok_or("storage channel missing — run: teledrive login")?;
        let bytes = unhex(&hexs)?;
        let channel = grammers_client::types::chat::PackedChat::from_bytes(&bytes)
            .map_err(|e| format!("bad channel reference: {e:?}"))?;
        Ok(Self { client, channel })
    }

    async fn with_flood_retry<T, F, Fut>(&self, mut f: F) -> Res<T>
    where F: FnMut() -> Fut, Fut: std::future::Future<Output = Res<T>> {
        let mut attempt = 0;
        loop {
            match f().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    attempt += 1;
                    if attempt > 5 { return Err(e); }
                    let wait = flood_wait_secs(&e)
                        .map(|s| s + 1)
                        .unwrap_or_else(|| 2u64.pow(attempt));
                    tokio::time::sleep(Duration::from_secs(wait.min(300))).await;
                }
            }
        }
    }

    pub async fn upload_blob(&self, path: &PathBuf, caption: &str) -> Res<i32> {
        let channel = self.channel;
        let path = path.clone();
        let caption = caption.to_string();
        self.with_flood_retry(|| {
            let (channel, path, caption) = (channel, path.clone(), caption.clone());
            async move {
                let uploaded = self.client.upload_file(&path).await
                    .map_err(|e| format!("upload: {e}"))?;
                let msg = self.client
                    .send_message(channel, InputMessage::text(caption.as_str()).file(uploaded))
                    .await.map_err(|e| format!("send: {e}"))?;
                Ok(msg.id())
            }
        }).await
    }

    pub async fn download_msg(&self, msg_id: i32, dest: &PathBuf) -> Res<()> {
        let channel = self.channel;
        let dest = dest.clone();
        self.with_flood_retry(|| {
            let (channel, dest) = (channel, dest.clone());
            async move {
                let msgs = self.client.get_messages_by_id(channel, &[msg_id]).await
                    .map_err(|e| format!("get message: {e}"))?;
                let msg = msgs.into_iter().next().flatten()
                    .ok_or("message not found on Telegram")?;
                let media = msg.media().ok_or("message has no media")?;
                self.client.download_media(&Downloadable::Media(media), &dest).await
                    .map_err(|e| format!("download: {e}"))?;
                Ok(())
            }
        }).await
    }

    pub async fn delete_msg(&self, msg_id: i32) -> Res<()> {
        let channel = self.channel;
        self.with_flood_retry(|| async move {
            self.client.delete_messages(channel, &[msg_id]).await
                .map_err(|e| format!("delete: {e}"))?;
            Ok(())
        }).await
    }

    /// Find newest index blob message id by scanning recent channel history.
    pub async fn find_index_msg(&self) -> Res<Option<i32>> {
        let mut iter = self.client.iter_messages(self.channel);
        let mut scanned = 0;
        while let Some(msg) = iter.next().await.map_err(|e| e.to_string())? {
            scanned += 1;
            if msg.text() == INDEX_MARKER { return Ok(Some(msg.id())); }
            if scanned > 500 { break; }
        }
        Ok(None)
    }
}

fn packed_channel_bytes(id: i64, access_hash: i64) -> Vec<u8> {
    // PackedChat layout (grammers-session 0.7 packed.rs): 17 bytes =
    // type byte (Broadcast 0b0011_0000 | has-hash 0b0100_0000) + id + hash.
    let mut v = vec![0b0111_0000u8];
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&access_hash.to_le_bytes());
    v
}
pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
pub fn unhex(s: &str) -> Res<Vec<u8>> {
    if s.len() % 2 != 0 { return Err("bad hex".into()); }
    (0..s.len()).step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex".to_string()))
        .collect()
}

/// Process the sync queue against Telegram. Returns (done, remaining).
pub async fn sync(drive: &mut Drive, progress: &mut dyn FnMut(&str)) -> Res<(usize, usize)> {
    let tg = Tg::open(drive).await?;
    // 1) pull newer remote index first (multi-device)
    if let Some(id) = tg.find_index_msg().await? {
        let tmp = drive.paths.data.join("remote-index.tmp");
        tg.download_msg(id, &tmp).await?;
        let blob = std::fs::read(&tmp).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&tmp);
        if drive.adopt_remote_index(&blob)? {
            progress("pulled newer index from Telegram");
        }
        if let Some(c) = &mut drive.config { c.index_msg_id = Some(id); }
    }
    // 2) drain queue
    let mut done = 0usize;
    let cap = drive.config.as_ref().map(|c| c.upload_cap_kbps).unwrap_or(0);
    while let Some(op) = drive.queue.first().cloned() {
        match &op {
            Op::UploadPart { path, remote_name } => {
                let blob = drive.paths.blobs().join(remote_name);
                if !blob.exists() {
                    // part vanished locally; drop op (verify will report)
                    drive.queue.remove(0); drive.save_queue()?; continue;
                }
                let started = std::time::Instant::now();
                let size = std::fs::metadata(&blob).map(|m| m.len()).unwrap_or(0);
                let msg_id = tg.upload_blob(&blob, "").await?;
                if cap > 0 {
                    let want = Duration::from_secs(size / (cap * 1024 / 8).max(1));
                    if started.elapsed() < want {
                        tokio::time::sleep(want - started.elapsed()).await;
                    }
                }
                if let Some(e) = drive.index.entries.get_mut(path) {
                    for p in &mut e.parts {
                        if &p.remote_name == remote_name { p.msg_id = Some(msg_id); }
                    }
                }
                progress(&format!("uploaded {path}"));
                drive.save_index()?;
            }
            Op::DeleteMsg { msg_id } => { tg.delete_msg(*msg_id).await?; }
            Op::PushIndex => {
                let tmp = drive.paths.data.join("index-upload.tdv");
                crate::store::write_private(&tmp, &drive.index_blob())?;
                let id = tg.upload_blob(&tmp, INDEX_MARKER).await?;
                let _ = std::fs::remove_file(&tmp);
                if let Some(c) = &mut drive.config {
                    if let Some(old) = c.index_msg_id {
                        if old != id { let _ = tg.delete_msg(old).await; }
                    }
                    c.index_msg_id = Some(id);
                }
                drive.save_config()?;
                progress("index synced");
            }
        }
        drive.queue.remove(0);
        drive.save_queue()?;
        done += 1;
    }
    Tg::save_session(drive, &tg.client)?;
    Ok((done, drive.queue.len()))
}

/// Download any missing local parts from Telegram.
pub async fn pull(drive: &mut Drive, progress: &mut dyn FnMut(&str)) -> Res<usize> {
    let tg = Tg::open(drive).await?;
    if let Some(id) = tg.find_index_msg().await? {
        let tmp = drive.paths.data.join("remote-index.tmp");
        tg.download_msg(id, &tmp).await?;
        let blob = std::fs::read(&tmp).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&tmp);
        drive.adopt_remote_index(&blob)?;
    }
    let mut fetched = 0;
    let entries: Vec<_> = drive.index.entries.values().cloned().collect();
    for e in entries {
        for p in &e.parts {
            let dest = drive.paths.blobs().join(&p.remote_name);
            if !dest.exists() {
                if let Some(id) = p.msg_id {
                    tg.download_msg(id, &dest).await?;
                    fetched += 1;
                    progress(&format!("downloaded {}", e.path));
                }
            }
        }
    }
    Tg::save_session(drive, &tg.client)?;
    Ok(fetched)
}

pub async fn logout(drive: &mut Drive) -> Res<()> {
    if let Ok(tg) = Tg::open(drive).await {
        let _ = tg.client.sign_out().await;
    }
    drive.wipe_session();
    if let Some(c) = &mut drive.config { c.channel_packed_hex = None; c.index_msg_id = None; }
    drive.save_config()
}

// keep Chat import used across grammers versions
#[allow(dead_code)]
fn _chat_marker(_: Option<Chat>) {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn flood_parse() {
        assert_eq!(flood_wait_secs("rpc error FLOOD_WAIT_42"), Some(42));
        assert_eq!(flood_wait_secs("other"), None);
    }
    #[test] fn hex_roundtrip() {
        assert_eq!(unhex(&hex(&[1, 2, 255])).unwrap(), vec![1, 2, 255]);
    }
}
