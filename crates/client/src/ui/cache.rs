use crate::ui::markdown::build_markdown_layout;
use cescord_proto::MessageId;
use egui::text::LayoutJob;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

const MAX_MARKDOWN_CACHE: usize = 512;
const MAX_HEIGHT_CACHE: usize = 2048;

#[derive(Default)]
pub struct UiCaches {
    pub images: HashMap<[u8; 32], egui::TextureHandle>,
    markdown_jobs: HashMap<u64, Arc<LayoutJob>>,
    pub row_heights: HashMap<(MessageId, Option<u64>), f32>,
}

impl UiCaches {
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

    pub fn record_row_height(&mut self, id: MessageId, edited_at: Option<u64>, height: f32) {
        if self.row_heights.len() >= MAX_HEIGHT_CACHE {
            self.row_heights.clear();
        }
        self.row_heights.insert((id, edited_at), height);
    }
}
