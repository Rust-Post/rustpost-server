//! The look of the web apps (docs/branding.md): what an administrator may
//! save, checked here, and what the pages read.
//!
//! Rules:
//! 1. A save replaces the texts whole and is refused when somebody saved
//!    since the revision it was made from; then nothing changes, images
//!    included.
//! 2. Every stored image is a PNG by its signature and header, at most
//!    [`MAX_IMAGE_BYTES`] and [`MAX_IMAGE_SIDE`] pixels a side. Nothing
//!    that can carry script (SVG) is stored.
//! 3. A colour is `#rrggbb` and nothing else.

use crate::{Mail, MailError, unix_now};
use rp_store::{BrandingImage, BrandingImageInfo, BrandingRecord, BrandingSave, StoreError};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const MAX_IMAGE_BYTES: usize = 256 * 1024;
pub const MAX_IMAGE_SIDE: u32 = 2048;
pub const MAX_NAME_CHARS: usize = 60;

/// Where an image goes. The names are those of the API and the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The logo on light backgrounds.
    Logo,
    /// The logo on dark backgrounds.
    LogoDark,
    /// The square symbol: small places and the browser's tab.
    Icon,
}

impl Slot {
    pub const ALL: [Slot; 3] = [Slot::Logo, Slot::LogoDark, Slot::Icon];

    pub fn as_str(self) -> &'static str {
        match self {
            Slot::Logo => "logo",
            Slot::LogoDark => "logoDark",
            Slot::Icon => "icon",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|slot| slot.as_str() == name)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ImageChange {
    #[default]
    Keep,
    Remove,
    /// The bytes of a PNG.
    Put(Vec<u8>),
}

/// A whole new branding, saved only over `expected_revision`.
#[derive(Clone, Debug, Default)]
pub struct BrandingChange {
    /// Blank is none.
    pub name: Option<String>,
    pub primary_color: Option<String>,
    pub accent_color: Option<String>,
    pub logo: ImageChange,
    pub logo_dark: ImageChange,
    pub icon: ImageChange,
    pub expected_revision: i64,
}

#[derive(Debug, Error)]
pub enum BrandingError {
    /// The field of this name does not have a valid value.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Not a PNG.
    #[error("{0} is not a PNG image")]
    NotPng(&'static str),
    /// Too many bytes or pixels.
    #[error("{0} is too large")]
    TooLarge(&'static str),
    #[error("the branding changed")]
    Changed,
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<StoreError> for BrandingError {
    fn from(error: StoreError) -> Self {
        Self::Mail(error.into())
    }
}

/// `#rrggbb` in lower case, if `raw` is a colour.
fn color(raw: &str) -> Option<String> {
    let digits = raw.trim().strip_prefix('#')?;
    (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("#{}", digits.to_ascii_lowercase()))
}

/// The width and height a PNG's header gives. `None` for anything that
/// does not start and end as a PNG does.
fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    const START: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR";
    const END: &[u8] = b"\0\0\0\0IEND\xae\x42\x60\x82";
    let header = bytes.strip_prefix(START)?;
    // 13 bytes of header data and its checksum come before the next chunk.
    if header.len() < 17 + END.len() || !bytes.ends_with(END) {
        return None;
    }
    let number = |at: usize| u32::from_be_bytes([0, 1, 2, 3].map(|i| header[at + i]));
    let (width, height) = (number(0), number(4));
    (width > 0 && height > 0).then_some((width, height))
}

fn checked_image(slot: Slot, png: Vec<u8>) -> Result<BrandingImage, BrandingError> {
    let name = slot.as_str();
    if png.len() > MAX_IMAGE_BYTES {
        return Err(BrandingError::TooLarge(name));
    }
    let (width, height) = png_size(&png).ok_or(BrandingError::NotPng(name))?;
    if width > MAX_IMAGE_SIDE || height > MAX_IMAGE_SIDE {
        return Err(BrandingError::TooLarge(name));
    }
    let hash = Sha256::digest(&png)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(BrandingImage {
        info: BrandingImageInfo {
            slot: name.to_owned(),
            hash,
            width: width as i32,
            height: height as i32,
        },
        png,
    })
}

fn checked(change: BrandingChange) -> Result<BrandingSave, BrandingError> {
    let name = change
        .name
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty());
    if name
        .as_ref()
        .is_some_and(|n| n.chars().count() > MAX_NAME_CHARS || n.chars().any(char::is_control))
    {
        return Err(BrandingError::Invalid("name"));
    }
    let checked_color = |raw: Option<String>, field| {
        raw.map(|raw| color(&raw).ok_or(BrandingError::Invalid(field)))
            .transpose()
    };
    let mut save = BrandingSave {
        name,
        primary_color: checked_color(change.primary_color, "primaryColor")?,
        accent_color: checked_color(change.accent_color, "accentColor")?,
        updated_at: unix_now(),
        ..BrandingSave::default()
    };
    for (slot, image) in [
        (Slot::Logo, change.logo),
        (Slot::LogoDark, change.logo_dark),
        (Slot::Icon, change.icon),
    ] {
        match image {
            ImageChange::Keep => {}
            ImageChange::Remove => save.remove_images.push(slot.as_str().to_owned()),
            ImageChange::Put(png) => save.put_images.push(checked_image(slot, png)?),
        }
    }
    Ok(save)
}

impl Mail {
    pub async fn branding(&self) -> crate::Result<BrandingRecord> {
        Ok(self.store.branding().await?)
    }

    pub async fn branding_image(&self, slot: Slot) -> crate::Result<Option<BrandingImage>> {
        Ok(self.store.branding_image(slot.as_str()).await?)
    }

    pub async fn update_branding(
        &self,
        change: BrandingChange,
    ) -> Result<BrandingRecord, BrandingError> {
        let expected = change.expected_revision;
        let save = checked(change)?;
        self.store
            .save_branding(save, expected)
            .await?
            .ok_or(BrandingError::Changed)
    }
}

/// The path the pages load an image from. It names the image's content, so
/// a browser may keep it for good.
pub fn image_url(image: &BrandingImageInfo) -> String {
    format!("/api/branding/{}/{}", image.slot, image.hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        out.extend(width.to_be_bytes());
        out.extend(height.to_be_bytes());
        out.extend([8, 6, 0, 0, 0, 1, 2, 3, 4]);
        out.extend(b"\0\0\0\0IEND\xae\x42\x60\x82");
        out
    }

    #[test]
    fn colours_are_six_hexadecimal_digits() {
        assert_eq!(color(" #1A6BB8 ").as_deref(), Some("#1a6bb8"));
        for bad in [
            "", "#", "1a6bb8", "#1a6bb", "#1a6bb8f", "#1a6bg8", "red", "#é6bb8",
        ] {
            assert_eq!(color(bad), None, "{bad}");
        }
    }

    #[test]
    fn images_are_whole_pngs_within_the_limits() {
        assert_eq!(png_size(&png(300, 80)), Some((300, 80)));
        let whole = png(300, 80);
        for cut in 0..whole.len() {
            assert_eq!(png_size(&whole[..cut]), None, "cut at {cut}");
        }
        assert_eq!(png_size(&png(0, 80)), None);
        assert_eq!(png_size(b"<svg xmlns='http://www.w3.org/2000/svg'/>"), None);

        assert!(checked_image(Slot::Logo, png(2048, 2048)).is_ok());
        for size in [(2049, 1), (1, 2049), (u32::MAX, 1)] {
            assert!(matches!(
                checked_image(Slot::Icon, png(size.0, size.1)),
                Err(BrandingError::TooLarge("icon"))
            ));
        }
        assert!(matches!(
            checked_image(Slot::Logo, vec![0; MAX_IMAGE_BYTES + 1]),
            Err(BrandingError::TooLarge("logo"))
        ));
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        let name = |name: &str| {
            checked(BrandingChange {
                name: Some(name.into()),
                ..Default::default()
            })
            .map(|save| save.name)
        };
        assert_eq!(name("  Acme  ").unwrap().as_deref(), Some("Acme"));
        assert_eq!(name("   ").unwrap(), None);
        assert!(name(&"é".repeat(MAX_NAME_CHARS)).is_ok());
        assert!(name(&"é".repeat(MAX_NAME_CHARS + 1)).is_err());
        assert!(name("Ac\nme").is_err());
    }
}
