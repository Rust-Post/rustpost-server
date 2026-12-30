//! The look of the web apps (docs/branding.md).

/// The stored branding. A server that never saved one has revision 0 and
/// nothing else set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrandingRecord {
    pub name: Option<String>,
    /// `#rrggbb`, lower case.
    pub primary_color: Option<String>,
    pub accent_color: Option<String>,
    /// One more at every save.
    pub revision: i64,
    pub updated_at: i64,
    /// The images there are, without their bytes, by slot.
    pub images: Vec<BrandingImageInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrandingImageInfo {
    pub slot: String,
    /// SHA-256 of the PNG, hexadecimal.
    pub hash: String,
    pub width: i32,
    pub height: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrandingImage {
    pub info: BrandingImageInfo,
    pub png: Vec<u8>,
}

/// A save: the texts replace the stored ones, and only the images named
/// here change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrandingSave {
    pub name: Option<String>,
    pub primary_color: Option<String>,
    pub accent_color: Option<String>,
    pub updated_at: i64,
    pub put_images: Vec<BrandingImage>,
    /// Slots to empty.
    pub remove_images: Vec<String>,
}
