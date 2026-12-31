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
    pub original_text: usize,
    pub append_string: usize,
    pub drop_string: usize,
    pub join_strings: usize,
    pub string_from_utf16: usize,
    pub apply_ttl: usize,
    pub destroy_batch_with_cache_cleanup: usize,
    pub destroy_with_cache_cleanup: usize,
    pub media_file_vtable: usize,
    pub media_photo_vtable: usize,
    pub self_destruct_index: usize,
    pub unarm_media_destroy: usize,
    pub unregister_ephemeral: usize,
    pub bottom_info_member: Option<usize>,
    pub hooks: &'static [(usize, [u8; 5], usize)],
}

pub(crate) const PROFILES: &[Profile] = include!("profiles_generated.rs");
