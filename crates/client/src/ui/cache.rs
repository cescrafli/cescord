use crate::ui::markdown::build_markdown_layout;
use cescord_proto::MessageId;
use egui::text::LayoutJob;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

const MAX_TEXTURE_CACHE: usize = 48;
const MAX_MARKDOWN_CACHE: usize = 512;
const MAX_HEIGHT_CACHE: usize = 2048;

pub type RowHeightKey = (MessageId, Option<u64>, u32, bool, bool, u8, bool);
type MarkdownCacheKey = (MessageId, [u8; 16], u32);

#[derive(Default)]
pub struct UiCaches {
    images: HashMap<[u8; 32], egui::TextureHandle>,
    image_order: VecDeque<[u8; 32]>,
    markdown_jobs: HashMap<MarkdownCacheKey, Arc<LayoutJob>>,
    markdown_order: VecDeque<MarkdownCacheKey>,
    pub row_heights: HashMap<RowHeightKey, f32>,
    row_height_order: VecDeque<RowHeightKey>,
}

impl UiCaches {
    pub fn is_empty(&self) -> bool {
        self.images.is_empty() && self.markdown_jobs.is_empty() && self.row_heights.is_empty()
    }

    pub fn clear(&mut self) {
        self.images.clear();
        self.image_order.clear();
        self.markdown_jobs.clear();
        self.markdown_order.clear();
        self.row_heights.clear();
        self.row_height_order.clear();
    }

    pub fn insert_image(&mut self, hash: [u8; 32], tex: egui::TextureHandle) {
        if !self.images.contains_key(&hash) {
            while self.image_order.len() >= MAX_TEXTURE_CACHE {
                if let Some(evicted) = self.image_order.pop_front() {
                    self.images.remove(&evicted);
                }
            }
            self.image_order.push_back(hash);
        }
        self.images.insert(hash, tex);
    }

    pub fn has_image(&self, hash: &[u8; 32]) -> bool {
        self.images.contains_key(hash)
    }

    pub fn get_image(&mut self, hash: &[u8; 32]) -> Option<&egui::TextureHandle> {
        if self.images.contains_key(hash) {
            if let Some(pos) = self.image_order.iter().position(|h| h == hash) {
                self.image_order.remove(pos);
                self.image_order.push_back(*hash);
            }
            return self.images.get(hash);
        }
        None
    }

    pub fn markdown_job(&mut self, msg_id: u64, body: &str, base_size: f32) -> Arc<LayoutJob> {
        let digest = blake3::hash(body.as_bytes());
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&digest.as_bytes()[..16]);
        let key = (msg_id, prefix, base_size.to_bits());

        if let Some(cached) = self.markdown_jobs.get(&key) {
            return Arc::clone(cached);
        }

        while self.markdown_order.len() >= MAX_MARKDOWN_CACHE {
            if let Some(evicted) = self.markdown_order.pop_front() {
                self.markdown_jobs.remove(&evicted);
            }
        }
        let job = Arc::new(build_markdown_layout(body, base_size));
        self.markdown_order.push_back(key);
        self.markdown_jobs.insert(key, Arc::clone(&job));
        job
    }

    pub fn width_bucket(available_width: f32) -> u32 {
        ((available_width.max(100.0)) / 16.0).round() as u32
    }

    pub fn record_row_height(&mut self, key: RowHeightKey, height: f32) {
        if !self.row_heights.contains_key(&key) {
            while self.row_height_order.len() >= MAX_HEIGHT_CACHE {
                if let Some(evicted) = self.row_height_order.pop_front() {
                    self.row_heights.remove(&evicted);
                }
            }
            self.row_height_order.push_back(key);
        }
        self.row_heights.insert(key, height);
    }
}
