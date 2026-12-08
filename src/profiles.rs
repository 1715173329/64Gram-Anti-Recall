// The launcher uses the file identity and the DLL uses the patch metadata.
#[allow(dead_code)]
pub(crate) struct Profile {
    pub sha256: &'static str,
    pub timestamp: u32,
    pub image_size: usize,
    pub entry_byte: u8,
    pub fire_deleted: usize,
    pub notify_item: usize,
    pub bottom_info: usize,
    pub drop_item: usize,
    pub original_text: usize,
    pub append_string: usize,
    pub append_utf16: usize,
    pub media_file_vtable: usize,
    pub media_photo_vtable: usize,
    pub hooks: [(usize, [u8; 5], usize); 7],
}

pub(crate) const PROFILES: &[Profile] = include!("profiles_generated.rs");
