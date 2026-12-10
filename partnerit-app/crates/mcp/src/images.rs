//! Images in tool results (work package 2.2: `tmux_rdp_screenshot` returns the desktop as a PNG).
//!
//! The brief asked for image content on [`crate::ToolOutput`] itself. It is added here as a side channel instead,
//! because a new field would break the exhaustive pattern `Ok(ToolOutput { text })` in `Host::call_tool` (`host.rs`),
//! and `Host::call_tool` / `call_tool_direct` return only `(text, is_error)`: carrying the image there would change the
//! host's call path, which this work package must not touch. With a field, `host.rs` would need `Ok(ToolOutput { text,
//! images })` and a return value that carries `images` to `server.rs`.
//!
//! How it works: the caller of a tool call (the MCP connection in `server.rs`, or the test driver around
//! `Host::call_tool_direct`) runs the call inside [`collect_images`]; a handler, which the host awaits inline on the same
//! task, attaches its image with [`attach_image`] (or builds its result with [`crate::ToolOutput::text_with_image`]).
//! The connection adds the images to a successful result as image content blocks after the text block; a failed
//! call's images are dropped. The audit record's `output_bytes` counts the text only. An image attached outside
//! [`collect_images`] (a handler called directly) is dropped.

use std::future::Future;
use std::sync::Mutex;

/// One image of a tool result.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolImage {
    /// The encoded image (for example PNG bytes).
    pub data: Vec<u8>,
    /// Its media type, for example `image/png`.
    pub mime_type: String,
}

impl std::fmt::Debug for ToolImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolImage").field("bytes", &self.data.len()).field("mime_type", &self.mime_type).finish()
    }
}

impl ToolImage {
    /// A PNG image.
    pub fn png(data: Vec<u8>) -> ToolImage {
        ToolImage { data, mime_type: "image/png".into() }
    }
}

tokio::task_local! {
    static IMAGES: Mutex<Vec<ToolImage>>;
}

/// Attaches `image` to the tool call being served. Returns `false` when no call collects images (the image is dropped).
pub fn attach_image(image: ToolImage) -> bool {
    IMAGES.try_with(|v| v.lock().unwrap_or_else(|p| p.into_inner()).push(image)).is_ok()
}

/// Runs one tool call and returns its output together with the images its handler attached, in order.
pub async fn collect_images<F: Future>(call: F) -> (F::Output, Vec<ToolImage>) {
    IMAGES
        .scope(Mutex::new(Vec::new()), async move {
            let out = call.await;
            let images = IMAGES.with(|v| std::mem::take(&mut *v.lock().unwrap_or_else(|p| p.into_inner())));
            (out, images)
        })
        .await
}

/// Standard base64 with padding, for the image content block of MCP.
pub(crate) fn base64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolOutput;

    #[tokio::test]
    async fn images_attached_inside_a_call_are_collected_in_order() {
        let (out, images) = collect_images(async {
            assert!(attach_image(ToolImage::png(vec![1, 2, 3])));
            ToolOutput::text_with_image("t", ToolImage { data: vec![4], mime_type: "image/jpeg".into() })
        })
        .await;
        assert_eq!(out, ToolOutput::text("t"));
        assert_eq!(images.len(), 2);
        assert_eq!((images[0].data.as_slice(), images[1].mime_type.as_str()), (&[1u8, 2, 3][..], "image/jpeg"));
        // Outside a collecting call: dropped, and the next call starts empty.
        assert!(!attach_image(ToolImage::png(vec![9])));
        let ((), images) = collect_images(async {}).await;
        assert!(images.is_empty());
        assert_eq!(base64(&[0xff, 0x00, 0x10]), "/wAQ");
    }
}
