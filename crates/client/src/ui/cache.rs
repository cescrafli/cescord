use crate::ui::markdown::build_markdown_layout;
use cescord_proto::MessageId;
use egui::text::LayoutJob;
use std::collections::{HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

const MAX_TEXTURE_CACHE: usize = 48;
const MAX_MARKDOWN_CACHE: usize = 512;
const MAX_HEIGHT_CACHE: usize = 2048;

#[derive(Default)]
pub struct UiCaches {
    images: HashMap<[u8; 32], egui::TextureHandle>,
    image_order: VecDeque<[u8; 32]>,
    markdown_jobs: HashMap<u64, Arc<LayoutJob>>,
    pub row_heights: HashMap<(MessageId, Option<u64>, u32, bool), f32>,
}

impl UiCaches {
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
        let mut h = DefaultHasher::new();
        msg_id.hash(&mut h);
        body.hash(&mut h);
        base_size.to_bits().hash(&mut h);
        let key = h.finish();

        if let Some(cached) = self.markdown_jobs.get(&key) {
            return Arc::clone(cached);
        }

        if self.markdown_jobs.len() >= MAX_MARKDOWN_CACHE {
            self.markdown_jobs.clear();
        }
        let job = Arc::new(build_markdown_layout(body, base_size));
        self.markdown_jobs.insert(key, Arc::clone(&job));
        job
    }

    pub fn width_bucket(available_width: f32) -> u32 {
        ((available_width.max(100.0)) / 16.0).round() as u32
    }

    pub fn record_row_height(
        &mut self,
        id: MessageId,
        edited_at: Option<u64>,
        width_bucket: u32,
        has_img: bool,
        height: f32,
    ) {
        if self.row_heights.len() >= MAX_HEIGHT_CACHE {
            self.row_heights.clear();
        }
        self.row_heights
            .insert((id, edited_at, width_bucket, has_img), height);
    }
}
