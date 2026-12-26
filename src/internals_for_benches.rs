//! Re-exports of `pub(crate)` functions that are needed for benchmarks.
#![allow(missing_docs)] // Not necessary to put a doc comment on the pub functions here

use anyhow::{Result, ensure};
use deltachat_contact_tools::EmailAddress;

use crate::chat::ChatId;
use crate::constants::Chattype;
use crate::context::Context;
use crate::key;
use crate::key::DcKey;
use crate::mimeparser::MimeMessage;
use crate::pgp;

pub fn key_from_asc(data: &str) -> Result<key::SignedSecretKey> {
    key::SignedSecretKey::from_asc(data)
}

pub async fn store_self_keypair(context: &Context, keypair: &key::SignedSecretKey) -> Result<()> {
    let new_keypair = key::store_self_keypair(context, keypair.clone()).await?;
    ensure!(new_keypair == *keypair, "Failed to set the keypair");
    Ok(())
}

pub async fn parse_and_get_text(context: &Context, imf_raw: &[u8]) -> Result<String> {
    let mime_parser = MimeMessage::from_bytes(context, imf_raw).await?;
    Ok(mime_parser.parts.into_iter().next().unwrap().msg)
}

pub async fn save_broadcast_secret(context: &Context, chat_id: ChatId, secret: &str) -> Result<()> {
    // Create fake chat if it does not exist yet.
    context
        .sql()
        .execute(
            "INSERT OR IGNORE INTO chats (id, type, name) VALUES (?, ?, ?)",
            (
                chat_id,
                Chattype::OutBroadcast,
                format!("channel {}", chat_id),
            ),
        )
        .await?;
    crate::chat::save_broadcast_secret(context, chat_id, secret).await
}

pub fn create_dummy_keypair(addr: &str) -> Result<key::SignedSecretKey> {
    pgp::create_keypair(EmailAddress::new(addr)?)
}

pub fn create_broadcast_secret() -> String {
    crate::tools::create_broadcast_secret()
}
