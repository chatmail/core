//! # QR code generation module.

use anyhow::{Context as _, Result};
use base64::Engine as _;
use qrcodegen::{QrCode, QrCodeEcc};

use crate::chat::{Chat, get_chat_id_by_grpid};
use crate::color::color_int_to_hex_string;
use crate::config::Config;
use crate::contact::{Contact, ContactId};
use crate::context::Context;
use crate::log::LogExt;
use crate::qr::{self, Qr};

/// Create a QR code from any input data.
pub async fn create_qr_svg(context: &Context, qrcode_content: &str) -> Result<String> {
    let all_size = 512.0;
    let qr_code_size = 416.0;
    let overlay = get_overlay(context, qrcode_content).await?;

    let qr = QrCode::encode_text(qrcode_content, QrCodeEcc::Medium)?;
    let mut svg = String::with_capacity(28000);
    let mut w = tagger::new(&mut svg);

    w.elem("svg", |d| {
        d.attr("xmlns", "http://www.w3.org/2000/svg")?;
        d.attr("viewBox", format_args!("0 0 {all_size} {all_size}"))?;
        d.attr("xmlns:xlink", "http://www.w3.org/1999/xlink")?; // required for enabling xlink:href on browsers
        Ok(())
    })?
    .build(|w| {
        // background
        w.single("rect", |d| {
            d.attr("x", 0)?;
            d.attr("y", 0)?;
            d.attr("width", all_size)?;
            d.attr("height", all_size)?;
            d.attr("style", "fill:#ffffff")?;
            Ok(())
        })?;
        // QR code
        w.elem("g", |d| {
            d.attr(
                "transform",
                format!(
                    "translate({},{})",
                    (all_size - qr_code_size) / 2.0,
                    ((all_size - qr_code_size) / 2.0)
                ),
            )
        })?
        .build(|w| {
            w.single("path", |d| {
                let mut path_data = String::with_capacity(0);
                let scale = qr_code_size / qr.size() as f32;

                for y in 0..qr.size() {
                    for x in 0..qr.size() {
                        if qr.get_module(x, y) {
                            path_data += &format!("M{x},{y}h1v1h-1z");
                        }
                    }
                }

                d.attr("style", "fill:#000000")?;
                d.attr("d", path_data)?;
                d.attr("transform", format!("scale({scale})"))
            })
        })?;
        draw_overlay(w, all_size / 2.0, all_size / 2.0, &overlay)
    })?;

    Ok(svg)
}

// from "bootstrap icons", https://icons.getbootstrap.com, MIT license
const SHIELD_ICON: &str = include_str!("../assets/qr_icon_shield.svg-part");

// from "fluent ui", https://github.com/microsoft/fluentui-system-icons, MIT license
const MULTIDEVICE_ICON: &str = include_str!("../assets/qr_icon_multidevice.svg-part");

/// Overlay shown in the middle of a QR code.
enum Overlay {
    /// Avatar image or a fallback letter.
    Avatar {
        image: Option<Vec<u8>>,
        fallback_color: String,
        fallback_letter: char,
    },
    /// Icon, 20x20 SVG content.
    Icon(&'static str),
    None,
}

async fn get_overlay(context: &Context, qrcode_content: &str) -> Result<Overlay> {
    let (image, color, name) = match qr::check_qr(context, qrcode_content).await {
        Ok(
            Qr::AskVerifyGroup { grpid, .. }
            | Qr::AskJoinBroadcast { grpid, .. }
            | Qr::WithdrawVerifyGroup { grpid, .. }
            | Qr::WithdrawJoinBroadcast { grpid, .. }
            | Qr::ReviveVerifyGroup { grpid, .. }
            | Qr::ReviveJoinBroadcast { grpid, .. },
        ) => {
            let Some((chat_id, _)) = get_chat_id_by_grpid(context, &grpid).await? else {
                return Ok(Overlay::None);
            };
            let chat = Chat::load_from_db(context, chat_id).await?;
            (
                chat.get_profile_image(context).await?,
                chat.get_color(context).await?,
                chat.get_name().to_string(),
            )
        }
        Ok(
            Qr::AskVerifyContact { contact_id, .. }
            | Qr::WithdrawVerifyContact { contact_id, .. }
            | Qr::ReviveVerifyContact { contact_id, .. },
        ) => {
            let contact = Contact::get_by_id(context, contact_id).await?;
            let name = match contact_id {
                ContactId::SELF => context
                    .get_config(Config::Displayname)
                    .await?
                    .unwrap_or_else(|| contact.get_addr().to_string()),
                _ => contact.get_display_name().to_string(),
            };
            (
                contact.get_profile_image(context).await?,
                contact.get_color(),
                name,
            )
        }
        Ok(Qr::Proxy { .. }) => return Ok(Overlay::Icon(SHIELD_ICON)),
        Ok(Qr::Backup2 { .. }) => return Ok(Overlay::Icon(MULTIDEVICE_ICON)),
        _ => return Ok(Overlay::None),
    };
    Ok(Overlay::Avatar {
        image: match image {
            Some(path) => tokio::fs::read(path)
                .await
                .context("Cannot read avatar for QR code")
                .log_err(context)
                .ok(),
            None => None,
        },
        fallback_color: color_int_to_hex_string(color),
        fallback_letter: name.chars().next().unwrap_or('#'),
    })
}

/// Draws `overlay` centered at `cx`/`cy` on top of a white circle.
fn draw_overlay<T: std::fmt::Write>(
    w: &mut tagger::ElemWriter<T>,
    cx: f32,
    cy: f32,
    overlay: &Overlay,
) -> std::fmt::Result {
    const OVERLAY_SIZE: f32 = 94.4;
    const HALF_OVERLAY_SIZE: f32 = OVERLAY_SIZE / 2.0;
    const BORDER_SIZE: f32 = 9.0;
    // Icons have 20x20 SVG content, have their own white border
    // and are drawn a bit bigger than avatars, so they cover roughly the same area as a circle.
    const ICON_SCALE: f32 = OVERLAY_SIZE * 1.14 / 20.0;

    if let Overlay::Avatar { .. } = overlay {
        w.single("circle", |d| {
            d.attr("cx", cx)?;
            d.attr("cy", cy)?;
            d.attr("r", HALF_OVERLAY_SIZE + BORDER_SIZE)?;
            d.attr("style", "fill:#ffffff")
        })?;
    }

    match overlay {
        Overlay::Avatar {
            image: Some(img), ..
        } => {
            w.elem("defs", tagger::no_attr())?.build(|w| {
                w.elem("clipPath", |d| d.attr("id", "avatar-cut"))?
                    .build(|w| {
                        w.single("circle", |d| {
                            d.attr("cx", cx)?;
                            d.attr("cy", cy)?;
                            d.attr("r", HALF_OVERLAY_SIZE)
                        })
                    })
            })?;

            w.single("image", |d| {
                d.attr("x", cx - HALF_OVERLAY_SIZE)?;
                d.attr("y", cy - HALF_OVERLAY_SIZE)?;
                d.attr("width", OVERLAY_SIZE)?;
                d.attr("height", OVERLAY_SIZE)?;
                d.attr("preserveAspectRatio", "none")?;
                d.attr("clip-path", "url(#avatar-cut)")?;
                d.attr(
                    "xlink:href", /* xlink:href is needed otherwise it won't even display in inkscape not to mention qt's QSvgHandler */
                    format!(
                        "data:image/jpeg;base64,{}",
                        base64::engine::general_purpose::STANDARD.encode(img)
                    ),
                )
            })
        }
        Overlay::Avatar {
            image: None,
            fallback_color: color,
            fallback_letter: letter,
        } => {
            w.single("circle", |d| {
                d.attr("cx", cx)?;
                d.attr("cy", cy)?;
                d.attr("r", HALF_OVERLAY_SIZE)?;
                d.attr("style", format!("fill:{color}"))
            })?;

            let avatar_font_size = OVERLAY_SIZE * 0.65;
            w.elem("text", |d| {
                // Baseline at half the cap height below the center, so the letter is centered.
                // `dominant-baseline` would be simpler, but is not supported by all renderers.
                d.attr("y", cy + avatar_font_size * 0.35)?;
                d.attr("x", cx)?;
                d.attr("text-anchor", "middle")?;
                d.attr(
                    "style",
                    format!(
                        "font-family:sans-serif;\
                            font-weight:400;\
                            font-size:{avatar_font_size}px;\
                            fill:#ffffff;"
                    ),
                )
            })?
            // Not `put_raw()`, which adds a leading space; some renderers keep it and shift the letter.
            .build(|w| {
                std::fmt::Write::write_str(&mut w.writer_safe(), &letter.to_uppercase().to_string())
            })
        }
        Overlay::Icon(icon) => w
            .elem("g", |d| {
                d.attr(
                    "transform",
                    format!(
                        "translate({},{}) scale({ICON_SCALE})",
                        cx - 10.0 * ICON_SCALE,
                        cy - 10.0 * ICON_SCALE,
                    ),
                )
            })?
            .build(|w| w.put_raw_escapable(icon)),
        Overlay::None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use crate::imex::BackupProvider;
    use crate::qr::format_backup;
    use crate::securejoin;
    use crate::test_utils::TestContextManager;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_create_qr_svg() -> Result<()> {
        let mut tcm = TestContextManager::new();
        let alice = &tcm.alice().await;
        let svg = create_qr_svg(alice, "this is a test QR code \" < > &").await?;
        assert!(svg.starts_with("<svg"));
        assert!(svg.ends_with("</svg>"));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_get_overlay() -> Result<()> {
        let mut tcm = TestContextManager::new();
        let alice = &tcm.alice().await;
        let bob = &tcm.bob().await;

        let overlay = get_overlay(alice, "hello").await?;
        assert!(matches!(overlay, Overlay::None));

        let overlay = get_overlay(alice, "socks5://127.0.0.1:9050").await?;
        assert!(matches!(overlay, Overlay::Icon(SHIELD_ICON)));

        let provider = BackupProvider::prepare(alice).await?;
        let overlay = get_overlay(alice, &format_backup(&provider.qr())?).await?;
        assert!(matches!(overlay, Overlay::Icon(MULTIDEVICE_ICON)));

        // Own contact QR code
        let qr = securejoin::get_securejoin_qr(alice, None).await?;
        let overlay = get_overlay(alice, &qr).await?;
        assert!(matches!(
            overlay,
            Overlay::Avatar {
                image: None,
                fallback_letter: 'a',
                ..
            }
        ));

        let file = alice.dir.path().join("avatar.png");
        tokio::fs::write(&file, include_bytes!("../test-data/image/avatar64x64.png")).await?;
        alice
            .set_config(Config::Selfavatar, Some(file.to_str().unwrap()))
            .await?;
        let overlay = get_overlay(alice, &qr).await?;
        assert!(matches!(overlay, Overlay::Avatar { image: Some(_), .. }));

        // Own group QR code
        let chat_id = crate::chat::create_group(alice, "Xyz").await?;
        let qr = securejoin::get_securejoin_qr(alice, Some(chat_id)).await?;
        let overlay = get_overlay(alice, &qr).await?;
        assert!(matches!(
            overlay,
            Overlay::Avatar {
                fallback_letter: 'X',
                ..
            }
        ));

        // Someone else's contact QR code
        let qr = securejoin::get_securejoin_qr(bob, None).await?;
        let overlay = get_overlay(alice, &qr).await?;
        assert!(matches!(
            overlay,
            Overlay::Avatar {
                image: None,
                fallback_letter: 'b',
                ..
            }
        ));

        // Someone else's group QR code, group unknown locally
        let chat_id = crate::chat::create_group(bob, "Bob's group").await?;
        let qr = securejoin::get_securejoin_qr(bob, Some(chat_id)).await?;
        let overlay = get_overlay(alice, &qr).await?;
        assert!(matches!(overlay, Overlay::None));
        Ok(())
    }

    /// The own contact QR code shows the own avatar, never the "Saved Messages" icon.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_get_overlay_not_using_saved_messages_icon() -> Result<()> {
        let mut tcm = TestContextManager::new();
        let alice = &tcm.alice().await;
        let saved_messages_chat = alice.get_self_chat().await;
        assert!(
            saved_messages_chat
                .get_profile_image(alice)
                .await?
                .is_some()
        );
        let qr = securejoin::get_securejoin_qr(alice, None).await?;

        let overlay = get_overlay(alice, &qr).await?;
        assert!(matches!(
            overlay,
            Overlay::Avatar {
                image: None,
                fallback_letter: 'a',
                ..
            }
        ));

        let file = alice.dir.path().join("avatar.png");
        tokio::fs::write(&file, include_bytes!("../test-data/image/avatar64x64.png")).await?;
        alice
            .set_config(Config::Selfavatar, Some(file.to_str().unwrap()))
            .await?;
        let avatar = tokio::fs::read(alice.get_config(Config::Selfavatar).await?.unwrap()).await?;
        let Overlay::Avatar { image, .. } = get_overlay(alice, &qr).await? else {
            panic!("own contact QR code has no avatar");
        };
        assert_eq!(image, Some(avatar));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_get_overlay_cannot_read_avatar() -> Result<()> {
        let mut tcm = TestContextManager::new();
        let alice = &tcm.alice().await;
        let file = alice.dir.path().join("avatar.png");
        tokio::fs::write(&file, include_bytes!("../test-data/image/avatar64x64.png")).await?;
        alice
            .set_config(Config::Selfavatar, Some(file.to_str().unwrap()))
            .await?;
        tokio::fs::remove_file(alice.get_config(Config::Selfavatar).await?.unwrap()).await?;

        let qr = securejoin::get_securejoin_qr(alice, None).await?;
        let overlay = get_overlay(alice, &qr).await?; // A missing avatar must not make QR code fail
        alice.assert_warn("Cannot read avatar for QR code").await;
        assert!(matches!(
            overlay,
            Overlay::Avatar {
                image: None,
                fallback_letter: 'a',
                ..
            }
        ));
        assert!(create_qr_svg(alice, &qr).await.is_ok());
        alice.assert_warn("Cannot read avatar for QR code").await;
        Ok(())
    }
}
