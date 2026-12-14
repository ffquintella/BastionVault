//! The screenshot (`features/mcp-brokered-sessions.md` §7.2 "Output"): the
//! worker hands over raw pixels and the vault encodes the PNG itself, so the
//! image carries no ancillary chunk and no upstream metadata by
//! construction, then downscales until it fits `rdp_max_png_bytes`.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bv_mcp::dispatcher::{RDP_DESKTOP_HEIGHT, RDP_DESKTOP_WIDTH};
use zeroize::{Zeroize, Zeroizing};

/// The pixel format the worker sends: RGB, 8 bits per channel, row-major,
/// no row padding.
pub const RDP_FRAME_FORMAT: &str = "rgb8";

/// How the worker may carry the pixels over the plugin protocol: `zlib`
/// (RFC 1950, so a frame fits one protocol message) or `raw`. Lossless both;
/// the vault inflates with a hard bound of exactly one frame.
pub const RDP_FRAME_ENCODINGS: &[&str] = &["zlib", "raw"];

/// Scales tried in turn, largest first, as `numerator / denominator`.
const SCALES: &[(u32, u32)] = &[(1, 1), (7, 8), (3, 4), (5, 8), (1, 2), (3, 8), (1, 4), (1, 8)];

/// An encoded screenshot. Its `Debug` shows the size, never the image.
pub struct Screenshot {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

impl std::fmt::Debug for Screenshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Screenshot({}x{}, {} PNG bytes)", self.width, self.height, self.png.len())
    }
}

/// The worker's frame as raw RGB. Only a frame of exactly the fixed desktop
/// is accepted: the model's coordinates are in it.
pub fn decode_transport_frame(
    width: u32,
    height: u32,
    format: &str,
    encoding: &str,
    data_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if format != RDP_FRAME_FORMAT {
        return Err(format!("the worker sent pixels as `{format}`; only `{RDP_FRAME_FORMAT}` is accepted"));
    }
    if (width, height) != (RDP_DESKTOP_WIDTH, RDP_DESKTOP_HEIGHT) {
        return Err(format!(
            "the worker sent a {width}x{height} frame; the desktop is {RDP_DESKTOP_WIDTH}x{RDP_DESKTOP_HEIGHT}"
        ));
    }
    let expected = width as usize * height as usize * 3;
    let bytes =
        Zeroizing::new(STANDARD.decode(data_b64).map_err(|_| "the worker's pixels are not base64".to_string())?);
    match encoding {
        "raw" if bytes.len() == expected => Ok(bytes),
        "raw" => Err(format!("the worker sent {} pixel bytes; a frame is {expected}", bytes.len())),
        "zlib" => match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&bytes, expected) {
            Ok(rgb) if rgb.len() == expected => Ok(Zeroizing::new(rgb)),
            Ok(mut rgb) => {
                let n = rgb.len();
                rgb.zeroize();
                Err(format!("the worker's pixels inflate to {n} bytes; a frame is {expected}"))
            }
            Err(mut e) => {
                e.output.zeroize();
                Err(format!("the worker's pixels do not inflate to one {expected}-byte frame"))
            }
        },
        other => Err(format!("the worker sent pixels encoded as `{other}`; only zlib or raw are accepted")),
    }
}

/// `rgb` as a PNG of at most `max_bytes`: at full size when it fits, else at
/// the first of [`SCALES`] that does. Refused when even the smallest does not.
pub fn encode_screenshot(rgb: &[u8], width: u32, height: u32, max_bytes: usize) -> Result<Screenshot, String> {
    if width == 0 || height == 0 || rgb.len() != width as usize * height as usize * 3 {
        return Err(format!("a {width}x{height} frame of {} bytes is not RGB", rgb.len()));
    }
    for (num, den) in SCALES {
        let (w, h) = ((width * num / den).max(1), (height * num / den).max(1));
        let png = if (w, h) == (width, height) {
            encode_png(rgb, w, h)?
        } else {
            let smaller = Zeroizing::new(downscale(rgb, width, height, w, h));
            encode_png(&smaller, w, h)?
        };
        if png.len() <= max_bytes {
            return Ok(Screenshot { png, width: w, height: h });
        }
    }
    Err(format!("the screenshot does not fit {max_bytes} bytes even at 1/8 scale"))
}

/// A truecolour PNG of `rgb`: signature, `IHDR`, `IDAT`, `IEND`, and no
/// other chunk -- no text, time, gamma, colour profile or physical size.
fn encode_png(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Balanced);
    let mut writer = encoder.write_header().map_err(|e| format!("the screenshot could not be encoded: {e}"))?;
    writer.write_image_data(rgb).map_err(|e| format!("the screenshot could not be encoded: {e}"))?;
    writer.finish().map_err(|e| format!("the screenshot could not be encoded: {e}"))?;
    Ok(out)
}

/// Area-average (box filter) downscale of `src` (`w`x`h` RGB) to `nw`x`nh`.
fn downscale(src: &[u8], w: u32, h: u32, nw: u32, nh: u32) -> Vec<u8> {
    let (w, h, nw, nh) = (w as usize, h as usize, nw as usize, nh as usize);
    let mut out = vec![0u8; nw * nh * 3];
    for dy in 0..nh {
        let y0 = dy * h / nh;
        let y1 = ((dy + 1) * h / nh).max(y0 + 1);
        for dx in 0..nw {
            let x0 = dx * w / nw;
            let x1 = ((dx + 1) * w / nw).max(x0 + 1);
            let mut acc = [0u64; 3];
            for y in y0..y1 {
                for x in x0..x1 {
                    let at = (y * w + x) * 3;
                    for (c, sum) in acc.iter_mut().enumerate() {
                        *sum += u64::from(src[at + c]);
                    }
                }
            }
            let n = ((y1 - y0) * (x1 - x0)) as u64;
            let at = (dy * nw + dx) * 3;
            for (c, sum) in acc.iter().enumerate() {
                out[at + c] = ((sum + n / 2) / n) as u8;
            }
        }
    }
    out
}

/// The chunk types of a PNG, in order. For tests and the transcript check.
pub fn png_chunk_types(png: &[u8]) -> Option<Vec<[u8; 4]>> {
    const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if png.get(..8)? != SIGNATURE {
        return None;
    }
    let mut at = 8;
    let mut types = Vec::new();
    while at < png.len() {
        let len = u32::from_be_bytes(png.get(at..at + 4)?.try_into().ok()?) as usize;
        let kind: [u8; 4] = png.get(at + 4..at + 8)?.try_into().ok()?;
        types.push(kind);
        at = at.checked_add(12 + len)?;
    }
    (at == png.len()).then_some(types)
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u32 = RDP_DESKTOP_WIDTH;
    const H: u32 = RDP_DESKTOP_HEIGHT;

    /// Deterministic noise: incompressible, so it must be downscaled.
    fn noise(w: u32, h: u32) -> Vec<u8> {
        let mut x: u32 = 0x9E37_79B9;
        (0..w * h * 3)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    fn desktop() -> Vec<u8> {
        (0..W * H).flat_map(|i| [(i % W / 5) as u8, (i / W / 4) as u8, 0x40]).collect()
    }

    /// §7.2 / Testing "The PNG has no ancillary chunks": IHDR, IDAT..., IEND
    /// and nothing else, truecolour 8-bit.
    #[test]
    fn the_png_has_no_ancillary_chunks() {
        let shot = encode_screenshot(&desktop(), W, H, 1 << 20).unwrap();
        let types = png_chunk_types(&shot.png).expect("a well-formed PNG");
        assert_eq!(types.first(), Some(b"IHDR"));
        assert_eq!(types.last(), Some(b"IEND"));
        assert!(types.iter().all(|t| t == b"IHDR" || t == b"IDAT" || t == b"IEND"), "{types:?}");
        // IHDR: width, height, depth 8, colour type 2 (truecolour).
        assert_eq!(&shot.png[16..20], &W.to_be_bytes());
        assert_eq!(&shot.png[20..24], &H.to_be_bytes());
        assert_eq!((shot.png[24], shot.png[25]), (8, 2));
        assert_eq!((shot.width, shot.height), (W, H), "an ordinary desktop is kept at full size");
    }

    /// An image over the cap is downscaled until it fits, aspect kept; one
    /// that never fits is refused, not cut.
    #[test]
    fn the_png_is_downscaled_until_it_fits_the_cap() {
        let rgb = noise(W, H);
        let shot = encode_screenshot(&rgb, W, H, 1 << 20).unwrap();
        assert!(shot.png.len() <= 1 << 20, "{}", shot.png.len());
        assert!(shot.width < W && shot.height < H);
        assert_eq!(shot.width * H, shot.height * W, "aspect ratio kept");
        assert!(png_chunk_types(&shot.png).unwrap().iter().all(|t| t == b"IHDR" || t == b"IDAT" || t == b"IEND"));
        let bigger = encode_screenshot(&rgb, W, H, 2 << 20).unwrap();
        assert!(bigger.width >= shot.width, "a larger cap never yields a smaller image");
        assert!(encode_screenshot(&rgb, W, H, 1000).unwrap_err().contains("1/8 scale"));
        assert!(encode_screenshot(&rgb[1..], W, H, 1 << 20).is_err(), "a short frame is refused");
    }

    #[test]
    fn a_box_downscale_averages() {
        let src = [0u8, 0, 0, 255, 255, 255, 0, 0, 0, 255, 255, 255];
        assert_eq!(downscale(&src, 2, 2, 1, 1), vec![128, 128, 128]);
        assert_eq!(downscale(&src, 4, 1, 2, 1), vec![128, 128, 128, 128, 128, 128]);
    }

    /// The transport is bounded to exactly one frame: a zlib bomb, a short
    /// frame, another size or format are refused.
    #[test]
    fn the_transport_frame_is_exactly_one_desktop() {
        let rgb = desktop();
        let zlib = miniz_oxide::deflate::compress_to_vec_zlib(&rgb, 6);
        let b64 = STANDARD.encode(&zlib);
        assert_eq!(decode_transport_frame(W, H, "rgb8", "zlib", &b64).unwrap().as_slice(), rgb.as_slice());
        assert_eq!(decode_transport_frame(W, H, "rgb8", "raw", &STANDARD.encode(&rgb)).unwrap().len(), rgb.len());

        let mut more = rgb.clone();
        more.push(0);
        let bomb = STANDARD.encode(miniz_oxide::deflate::compress_to_vec_zlib(&more, 6));
        assert!(decode_transport_frame(W, H, "rgb8", "zlib", &bomb).is_err(), "one byte past a frame is refused");
        let short = STANDARD.encode(miniz_oxide::deflate::compress_to_vec_zlib(&rgb[3..], 6));
        assert!(decode_transport_frame(W, H, "rgb8", "zlib", &short).is_err());
        assert!(decode_transport_frame(W, H, "rgb8", "raw", &STANDARD.encode(&rgb[3..])).is_err());
        assert!(decode_transport_frame(1920, 1080, "rgb8", "zlib", &b64).unwrap_err().contains("1280x800"));
        assert!(decode_transport_frame(W, H, "bgra8", "zlib", &b64).is_err());
        assert!(decode_transport_frame(W, H, "rgb8", "png", &b64).is_err());
        assert!(decode_transport_frame(W, H, "rgb8", "zlib", "!!not base64!!").is_err());
    }
}
