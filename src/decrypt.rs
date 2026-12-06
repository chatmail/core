//! Helper functions for decryption.
//! The actual decryption is done in the [`crate::pgp`] module.

use std::collections::HashSet;
use std::io::Cursor;
use std::sync::atomic::Ordering;

use anyhow::{Context as _, Result, bail};
use mailparse::ParsedMail;
use pgp::composed::DecryptionOptions;
use pgp::composed::Esk;
use pgp::composed::Message;
use pgp::composed::PlainSessionKey;
use pgp::composed::SignedSecretKey;
use pgp::composed::TheRing;
use pgp::composed::decrypt_session_key_with_password;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::SymKeyEncryptedSessionKey;
use pgp::types::Password;
use pgp::types::Seipdv1ReadMode;
use pgp::types::StringToKey;
use sha2::{Digest as _, Sha256};

use crate::chat::ChatId;
use crate::constants::Chattype;
use crate::contact::ContactId;
use crate::context::Context;
use crate::key::self_fingerprint;
use crate::key::{Fingerprint, SignedPublicKey, load_self_secret_keyring_arc};
use crate::token::Namespace;

/// Tries to decrypt the message,
/// returning a tuple of `(decrypted_message, fingerprint)`.
#[cfg(test)]
pub(crate) async fn decrypt(
    context: &Context,
    mail: &mailparse::ParsedMail<'_>,
) -> Result<Option<(Message<'static>, Option<String>)>> {
    decrypt_inner(context, mail, false)
        .await
        .map(|opt| opt.map(|(_bytes, msg, fp)| (msg, fp)))
}

/// Tries to decrypt the message and reads the streaming payload on the blocking thread pool,
/// returning a tuple of `(decrypted_bytes, decrypted_message, fingerprint)`.
pub(crate) async fn decrypt_to_bytes(
    context: &Context,
    mail: &mailparse::ParsedMail<'_>,
) -> Result<Option<(Vec<u8>, Message<'static>, Option<String>)>> {
    decrypt_inner(context, mail, true).await
}

async fn decrypt_inner(
    context: &Context,
    mail: &mailparse::ParsedMail<'_>,
    read_payload: bool,
) -> Result<Option<(Vec<u8>, Message<'static>, Option<String>)>> {
    // `pgp::composed::Message` is huge (>4kb), so, make sure that it is in a Box when held over an await point
    let Some(msg) = get_encrypted_pgp_message_boxed(mail)? else {
        return Ok(None);
    };
    let expected_sender_fingerprint: Option<String>;

    let abort_early = true;

    // Use streaming mode for SEIPDv1 decryption to save memory.
    // This was the default in rPGP 0.19.0
    // and requires explicitly changing the mode in rPGP 0.20.0.
    // SEPIDv2 is decrypted in streaming mode in any case.
    let decrypt_options =
        DecryptionOptions::new().set_seipdv1_read_mode(Seipdv1ReadMode::Streaming);

    let (mail_raw, plain) = if let Message::Encrypted { esk, .. } = &*msg
        // We only allow one ESK for symmetrically encrypted messages
        // to avoid dealing with messages that are encrypted to multiple symmetric keys
        // or a mix of symmetric and asymmetric keys:
        && let [Esk::SymKeyEncryptedSessionKey(esk)] = &esk[..]
    {
        check_symmetric_encryption(esk)?;
        let (psk, fingerprint) = decrypt_session_key_symmetrically(context, esk)
            .await
            .context("decrypt_session_key_symmetrically")?;
        expected_sender_fingerprint = fingerprint;

        tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, Message<'static>)> {
            let ring = TheRing {
                session_keys: vec![psk],
                decrypt_options,
                ..Default::default()
            };

            let (plain, _ring_result) = msg
                .decrypt_the_ring(ring, abort_early)
                .context("decrypt_the_ring")?;

            let mut plain: Message<'static> = plain.decompress()?;
            // Consume the streaming decrypted+decompressed payload on the blocking pool
            // rather than stalling a Tokio async worker thread.
            let mail_raw = if read_payload {
                plain.as_data_vec().unwrap_or_default()
            } else {
                Vec::new()
            };
            Ok((mail_raw, plain))
        })
        .await??
    } else {
        // Message is asymmetrically encrypted
        let secret_keys = load_self_secret_keyring_arc(context).await?;
        expected_sender_fingerprint = None;

        tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, Message<'static>)> {
            let secret_keys: Vec<&SignedSecretKey> = secret_keys.iter().collect();
            let ring = TheRing {
                secret_keys,
                decrypt_options,
                ..Default::default()
            };
            let (plain, _ring_result) = msg
                .decrypt_the_ring(ring, abort_early)
                .context("decrypt_the_ring")?;

            let mut plain: Message<'static> = plain.decompress()?;
            let mail_raw = if read_payload {
                plain.as_data_vec().unwrap_or_default()
            } else {
                Vec::new()
            };
            Ok((mail_raw, plain))
        })
        .await??
    };

    Ok(Some((mail_raw, plain, expected_sender_fingerprint)))
}

/// Fast-path SKESK trial decryption helper that avoids per-candidate S2K/Password heap allocations
/// when using the standard `Salted(SHA-256)` S2K with key sizes <= 32 bytes.
enum FastSaltedTrial<'a> {
    Sha256 {
        esk: &'a SymKeyEncryptedSessionKey,
        base_hasher: Sha256,
        key_size: usize,
        is_direct_s2k: bool,
        sym_alg: SymmetricKeyAlgorithm,
    },
    Generic(&'a SymKeyEncryptedSessionKey),
}

impl<'a> FastSaltedTrial<'a> {
    fn new(esk: &'a SymKeyEncryptedSessionKey) -> Self {
        if let Some(StringToKey::Salted {
            hash_alg: HashAlgorithm::Sha256,
            salt,
        }) = esk.s2k()
            && let Some(sym_alg) = esk.sym_algorithm()
            && sym_alg != SymmetricKeyAlgorithm::Plaintext
            && let Some(enc_key) = esk.encrypted_key()
            && sym_alg.key_size() <= 32
        {
            let mut base_hasher = Sha256::new();
            base_hasher.update(salt);
            return Self::Sha256 {
                esk,
                base_hasher,
                key_size: sym_alg.key_size(),
                is_direct_s2k: enc_key.is_empty(),
                sym_alg,
            };
        }
        Self::Generic(esk)
    }

    fn try_secret(&self, secret: &[u8]) -> Option<PlainSessionKey> {
        match self {
            Self::Sha256 {
                esk,
                base_hasher,
                key_size,
                is_direct_s2k,
                sym_alg,
            } => {
                let mut h = base_hasher.clone();
                h.update(secret);
                let digest = h.finalize();
                let key = digest.get(..*key_size)?;
                if *is_direct_s2k {
                    Some(PlainSessionKey::V3_4 {
                        key: key.into(),
                        sym_alg: *sym_alg,
                    })
                } else {
                    esk.decrypt(key).ok()
                }
            }
            Self::Generic(esk) => {
                decrypt_session_key_with_password(esk, &Password::from(secret)).ok()
            }
        }
    }

    fn try_prefixed_secrets(
        &self,
        prefix: &[u8],
        suffixes: &[String],
    ) -> Option<PlainSessionKey> {
        match self {
            Self::Sha256 {
                esk,
                base_hasher,
                key_size,
                is_direct_s2k,
                sym_alg,
            } => {
                let mut prefixed_hasher = base_hasher.clone();
                prefixed_hasher.update(prefix);
                for suffix in suffixes {
                    let mut h = prefixed_hasher.clone();
                    h.update(suffix.as_bytes());
                    let digest = h.finalize();
                    let Some(key) = digest.get(..*key_size) else {
                        continue;
                    };
                    if *is_direct_s2k {
                        return Some(PlainSessionKey::V3_4 {
                            key: key.into(),
                            sym_alg: *sym_alg,
                        });
                    }
                    if let Ok(psk) = esk.decrypt(key) {
                        return Some(psk);
                    }
                }
                None
            }
            Self::Generic(esk) => {
                let mut buf = Vec::with_capacity(prefix.len().saturating_add(32));
                for suffix in suffixes {
                    buf.clear();
                    buf.extend_from_slice(prefix);
                    buf.extend_from_slice(suffix.as_bytes());
                    if let Ok(psk) = decrypt_session_key_with_password(esk, &Password::from(&buf[..])) {
                        return Some(psk);
                    }
                }
                None
            }
        }
    }
}

enum SymmMatch {
    Bobstate(PlainSessionKey, String),
    Broadcast(PlainSessionKey, ChatId),
    AuthToken(PlainSessionKey),
}

async fn decrypt_session_key_symmetrically(
    context: &Context,
    esk: &SymKeyEncryptedSessionKey,
) -> Result<(PlainSessionKey, Option<String>)> {
    let self_fp = self_fingerprint(context).await?.to_string();
    let last_chat_id = context.last_broadcast_chat_id.load(Ordering::Relaxed);

    // Fetch candidate secrets in a short read transaction and immediately release the SQLite
    // connection before running CPU-intensive trial decryption on the blocking pool.
    let (bobstate_candidates, mut broadcast_candidates) = context
        .sql
        .call(true, |conn| {
            let mut bob_stmt = conn.prepare_cached("SELECT invite FROM bobstate")?;
            let mut bob_rows = bob_stmt.query(())?;
            let mut bobstate = Vec::new();
            while let Some(row) = bob_rows.next()? {
                let invite: crate::securejoin::QrInvite = row.get(0)?;
                let alice_fp = invite.fingerprint().hex();
                let shared_secret = format!("securejoin/{alice_fp}/{}", invite.authcode());
                bobstate.push((shared_secret, alice_fp));
            }

            // Order newest broadcast channels first so active channels match quickly.
            let mut bc_stmt = conn.prepare_cached(
                "SELECT secret, chat_id FROM broadcast_secrets ORDER BY chat_id DESC",
            )?;
            let mut bc_rows = bc_stmt.query(())?;
            let mut broadcasts = Vec::new();
            while let Some(row) = bc_rows.next()? {
                let secret: String = row.get(0)?;
                let chat_id: ChatId = row.get(1)?;
                broadcasts.push((secret, chat_id));
            }
            Ok((bobstate, broadcasts))
        })
        .await?;

    // Hoist the most recently matched broadcast channel to position 0 for O(1) steady-state hits.
    if last_chat_id != 0
        && let Some(pos) = broadcast_candidates
            .iter()
            .position(|(_, cid)| cid.to_u32() == last_chat_id)
        && pos > 0
    {
        broadcast_candidates.swap(0, pos);
    }

    let esk_clone = esk.clone();
    let first_match = tokio::task::spawn_blocking(move || -> Option<SymmMatch> {
        let trial = FastSaltedTrial::new(&esk_clone);

        // 1. Try bobstate AUTH tokens (usually 0..2 entries).
        for (secret, alice_fp) in &bobstate_candidates {
            if let Some(psk) = trial.try_secret(secret.as_bytes()) {
                return Some(SymmMatch::Bobstate(psk, alice_fp.clone()));
            }
        }

        // 2. Try broadcast secrets (MRU first, then newest chat_id first).
        for (secret, chat_id) in &broadcast_candidates {
            if let Some(psk) = trial.try_secret(secret.as_bytes()) {
                return Some(SymmMatch::Broadcast(psk, *chat_id));
            }
        }

        None
    })
    .await?;

    let matched = if let Some(m) = first_match {
        Some(m)
    } else {
        // 3. Only load own AUTH tokens from SQLite if neither bobstate nor broadcast matched.
        let auth_tokens: Vec<String> = context
            .sql
            .query_map_vec(
                "SELECT token FROM tokens WHERE namespc=? ORDER BY id DESC",
                (Namespace::Auth,),
                |row| row.get::<_, String>(0).map_err(Into::into),
            )
            .await?;

        if auth_tokens.is_empty() {
            None
        } else {
            let esk_clone = esk.clone();
            tokio::task::spawn_blocking(move || -> Option<SymmMatch> {
                let trial = FastSaltedTrial::new(&esk_clone);
                let prefix = format!("securejoin/{self_fp}/");
                trial
                    .try_prefixed_secrets(prefix.as_bytes(), &auth_tokens)
                    .map(SymmMatch::AuthToken)
            })
            .await?
        }
    };

    match matched {
        Some(SymmMatch::Bobstate(psk, fp)) => Ok((psk, Some(fp))),
        Some(SymmMatch::Broadcast(psk, chat_id)) => {
            context
                .last_broadcast_chat_id
                .store(chat_id.to_u32(), Ordering::Relaxed);
            let fp = resolve_broadcast_owner_fingerprint(context, chat_id).await?;
            Ok((psk, fp))
        }
        Some(SymmMatch::AuthToken(psk)) => Ok((psk, None)),
        None => bail!("Could not find symmetric secret for session key"),
    }
}

async fn resolve_broadcast_owner_fingerprint(
    context: &Context,
    chat_id: ChatId,
) -> Result<Option<String>> {
    context
        .sql
        .call(true, move |conn| {
            let chat_type: Chattype = conn
                .prepare_cached("SELECT type FROM chats WHERE id=?")?
                .query_one((chat_id,), |row| row.get(0))?;
            if chat_type == Chattype::OutBroadcast {
                // An attacker who knows the secret will also know who owns it,
                // and it's easiest code-wise to just return None here.
                // But we could alternatively return the self fingerprint here
                Ok(None)
            } else if chat_type == Chattype::InBroadcast {
                let contact_id: ContactId = conn
                    .prepare_cached(
                        "SELECT contact_id FROM chats_contacts WHERE chat_id=? AND contact_id>9",
                    )?
                    .query_one((chat_id,), |row| row.get(0))
                    .context("Find InBroadcast owner")?;
                let fp: String = conn
                    .prepare_cached("SELECT fingerprint FROM contacts WHERE id=?")?
                    .query_one((contact_id,), |row| row.get(0))
                    .context("Find owner fingerprint")?;
                Ok(Some(fp))
            } else {
                bail!("Chat {chat_id} is not a broadcast but {chat_type}")
            }
        })
        .await
}

/// Returns Ok(()) if we want to try symmetrically decrypting the message,
/// and Err with a reason if symmetric decryption should not be tried.
///
/// A DoS attacker could send a message with a lot of encrypted session keys,
/// all of which use a very hard-to-compute string2key algorithm.
/// We would then try to decrypt all of the encrypted session keys
/// with all of the known shared secrets.
/// In order to prevent this, we do not try to symmetrically decrypt messages
/// that use a string2key algorithm other than 'Salted'.
pub(crate) fn check_symmetric_encryption(esk: &SymKeyEncryptedSessionKey) -> Result<()> {
    match esk.s2k() {
        Some(StringToKey::Salted { .. }) => Ok(()),
        _ => bail!("unsupported string2key algorithm"),
    }
}

/// Turns a [`ParsedMail`] into [`pgp::composed::Message`].
/// [`pgp::composed::Message`] is huge (over 4kb),
/// so, it is put on the heap using [`Box`].
pub fn get_encrypted_pgp_message_boxed<'a>(
    mail: &'a ParsedMail<'a>,
) -> Result<Option<Box<Message<'static>>>> {
    let Some(encrypted_data_part) = get_encrypted_mime(mail) else {
        return Ok(None);
    };
    let data = encrypted_data_part.get_body_raw()?;
    let cursor = Cursor::new(data);
    let (msg, _headers) = Message::from_armor(cursor)?;
    Ok(Some(Box::new(msg)))
}

/// Returns a reference to the encrypted payload of a message.
pub fn get_encrypted_mime<'a, 'b>(mail: &'a ParsedMail<'b>) -> Option<&'a ParsedMail<'b>> {
    get_autocrypt_mime(mail)
        .or_else(|| get_mixed_up_mime(mail))
        .or_else(|| get_attachment_mime(mail))
}

/// Returns a reference to the encrypted payload of a ["Mixed
/// Up"][pgpmime-message-mangling] message.
///
/// According to [RFC 3156] encrypted messages should have
/// `multipart/encrypted` MIME type and two parts, but Microsoft
/// Exchange and ProtonMail IMAP/SMTP Bridge are known to mangle this
/// structure by changing the type to `multipart/mixed` and prepending
/// an empty part at the start.
///
/// ProtonMail IMAP/SMTP Bridge prepends a part literally saying
/// "Empty Message", so we don't check its contents at all, checking
/// only for `text/plain` type.
///
/// Returns `None` if the message is not a "Mixed Up" message.
///
/// [RFC 3156]: https://www.rfc-editor.org/info/rfc3156
/// [pgpmime-message-mangling]: https://tools.ietf.org/id/draft-dkg-openpgp-pgpmime-message-mangling-00.html
fn get_mixed_up_mime<'a, 'b>(mail: &'a ParsedMail<'b>) -> Option<&'a ParsedMail<'b>> {
    if mail.ctype.mimetype != "multipart/mixed" {
        return None;
    }
    if let [first_part, second_part, third_part] = &mail.subparts[..] {
        if first_part.ctype.mimetype == "text/plain"
            && second_part.ctype.mimetype == "application/pgp-encrypted"
            && third_part.ctype.mimetype == "application/octet-stream"
        {
            Some(third_part)
        } else {
            None
        }
    } else {
        None
    }
}

/// Returns a reference to the encrypted payload of a message turned into attachment.
///
/// Google Workspace has an option "Append footer" which appends standard footer defined
/// by administrator to all outgoing messages. However, there is no plain text part in
/// encrypted messages sent by Delta Chat, so Google Workspace turns the message into
/// multipart/mixed MIME, where the first part is an empty plaintext part with a footer
/// and the second part is the original encrypted message.
fn get_attachment_mime<'a, 'b>(mail: &'a ParsedMail<'b>) -> Option<&'a ParsedMail<'b>> {
    if mail.ctype.mimetype != "multipart/mixed" {
        return None;
    }
    if let [first_part, second_part] = &mail.subparts[..] {
        if first_part.ctype.mimetype == "text/plain"
            && second_part.ctype.mimetype == "multipart/encrypted"
        {
            get_autocrypt_mime(second_part)
        } else {
            None
        }
    } else {
        None
    }
}

/// Returns a reference to the encrypted payload of a valid PGP/MIME message.
///
/// Returns `None` if the message is not a valid PGP/MIME message.
fn get_autocrypt_mime<'a, 'b>(mail: &'a ParsedMail<'b>) -> Option<&'a ParsedMail<'b>> {
    if mail.ctype.mimetype != "multipart/encrypted" {
        return None;
    }
    if let [first_part, second_part] = &mail.subparts[..] {
        if first_part.ctype.mimetype == "application/pgp-encrypted"
            && second_part.ctype.mimetype == "application/octet-stream"
        {
            Some(second_part)
        } else {
            None
        }
    } else {
        None
    }
}

/// Validates signatures of Multipart/Signed message part, as defined in RFC 1847.
///
/// Returns the signed part and the set of key
/// fingerprints for which there is a valid signature.
///
/// Returns None if the message is not Multipart/Signed or doesn't contain necessary parts.
pub(crate) fn validate_detached_signature<'a, 'b>(
    mail: &'a ParsedMail<'b>,
    public_keyring_for_validate: &[SignedPublicKey],
) -> Option<(&'a ParsedMail<'b>, HashSet<Fingerprint>)> {
    if mail.ctype.mimetype != "multipart/signed" {
        return None;
    }

    if let [first_part, second_part] = &mail.subparts[..] {
        // First part is the content, second part is the signature.
        let content = first_part.raw_bytes;
        let ret_valid_signatures = match second_part.get_body_raw() {
            Ok(signature) => {
                crate::pgp::pk_validate(content, &signature, public_keyring_for_validate)
                    .unwrap_or_default()
            }
            Err(_) => Default::default(),
        };
        Some((first_part, ret_valid_signatures))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use mailparse::MailHeaderMap as _;

    use super::*;
    use crate::test_utils::TestContext;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_mixed_up_mime() -> Result<()> {
        // "Mixed Up" mail as received when sending an encrypted
        // message using Delta Chat Desktop via ProtonMail IMAP/SMTP
        // Bridge.
        let mixed_up_mime = include_bytes!("../test-data/message/protonmail-mixed-up.eml");
        let mail = mailparse::parse_mail(mixed_up_mime)?;
        assert!(get_autocrypt_mime(&mail).is_none());
        assert!(get_mixed_up_mime(&mail).is_some());
        assert!(get_attachment_mime(&mail).is_none());

        // Same "Mixed Up" mail repaired by Thunderbird 78.9.0.
        //
        // It added `X-Enigmail-Info: Fixed broken PGP/MIME message`
        // header although the repairing is done by the built-in
        // OpenPGP support, not Enigmail.
        let repaired_mime = include_bytes!("../test-data/message/protonmail-repaired.eml");
        let mail = mailparse::parse_mail(repaired_mime)?;
        assert!(get_autocrypt_mime(&mail).is_some());
        assert!(get_mixed_up_mime(&mail).is_none());
        assert!(get_attachment_mime(&mail).is_none());

        // Another form of "Mixed Up" mail created by Google Workspace,
        // where original message is turned into attachment to empty plaintext message.
        let attachment_mime = include_bytes!("../test-data/message/google-workspace-mixed-up.eml");
        let mail = mailparse::parse_mail(attachment_mime)?;
        assert!(get_autocrypt_mime(&mail).is_none());
        assert!(get_mixed_up_mime(&mail).is_none());
        assert!(get_attachment_mime(&mail).is_some());

        let bob = TestContext::new_bob().await;
        let (mut decrypted, expected_sender_fingerprint) = decrypt(&bob, &mail).await?.unwrap();
        assert_eq!(expected_sender_fingerprint, None);
        let decrypted = decrypted.as_data_vec()?;
        let decrypted = mailparse::parse_mail(&decrypted)?;
        assert_eq!(decrypted.ctype.mimetype, "multipart/signed");
        let signed_part = &decrypted.subparts[0];
        assert_eq!(
            signed_part.headers.get_first_value("Subject").unwrap(),
            "Hello, Bob!"
        );
        assert_eq!(
            signed_part.subparts[0].get_body()?,
            "Hello from Thunderbird!\r\n\r\n"
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_mixed_up_mime_long() -> Result<()> {
        // Long "mixed-up" mail as received when sending an encrypted message using Delta Chat
        // Desktop via MS Exchange (actually made with TB though).
        let mixed_up_mime = include_bytes!("../test-data/message/mixed-up-long.eml");

        let bob = TestContext::new_bob().await;
        let mail = mailparse::parse_mail(mixed_up_mime)?;
        let (mut decrypted, expected_sender_fingerprint) = decrypt(&bob, &mail).await?.unwrap();
        assert_eq!(expected_sender_fingerprint, None);
        let decrypted = decrypted.as_data_vec()?;
        let decrypted = mailparse::parse_mail(&decrypted)?;
        assert_eq!(decrypted.ctype.mimetype, "multipart/signed");
        let text_part = &decrypted.subparts[0].subparts[0];
        assert_eq!(text_part.ctype.mimetype, "text/plain");
        let text = text_part.get_body()?;
        assert!(text.starts_with("//! # Blob directory management."));
        assert!(text.len() > 50000);

        assert!(get_autocrypt_mime(&mail).is_none());
        assert!(get_mixed_up_mime(&mail).is_some());
        assert!(get_attachment_mime(&mail).is_none());

        Ok(())
    }
}
