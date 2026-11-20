//! BGRA to I420 (YUV 4:2:0) colour conversion and back.
//!
//! The encoder wants planar YUV; the capturer gives BGRA. We use full-range
//! BT.601 coefficients. The encode and decode conversions here are exact
//! inverses of each other (within rounding), so a frame that is converted,
//! encoded losslessly and converted back matches the original closely.

use addesk_capture::Frame;

/// A planar I420 image: a full-size Y plane, then half-size U and V planes.
/// Width and height must be even (required by 4:2:0 subsampling).
pub struct I420Buffer {
    pub width: u32,
    pub height: u32,
    /// Y plane (`width`*`height`), then U, then V (each `width/2`*`height/2`).
    pub data: Vec<u8>,
}

impl I420Buffer {
    pub fn chroma_width(&self) -> u32 {
        self.width / 2
    }
    pub fn chroma_height(&self) -> u32 {
        self.height / 2
    }

    fn y_len(&self) -> usize {
        (self.width * self.height) as usize
    }
    fn c_len(&self) -> usize {
        (self.chroma_width() * self.chroma_height()) as usize
    }

    pub fn y_plane(&self) -> &[u8] {
        &self.data[..self.y_len()]
    }
    pub fn u_plane(&self) -> &[u8] {
        let y = self.y_len();
        &self.data[y..y + self.c_len()]
    }
    pub fn v_plane(&self) -> &[u8] {
        let y = self.y_len();
        let c = self.c_len();
        &self.data[y + c..y + 2 * c]
    }

    /// Converts a BGRA frame to I420. The width and height are made even by
    /// dropping the last row or column if necessary. Runs in parallel strips.
    pub fn from_bgra(frame: &Frame) -> I420Buffer {
        Self::from_bgra_with(frame, worker_threads())
    }

    /// [`from_bgra`](Self::from_bgra) with an explicit thread count (for tests
    /// and benchmarks). The result does not depend on `threads`.
    pub fn from_bgra_with(frame: &Frame, threads: usize) -> I420Buffer {
        let width = frame.width & !1;
        let height = frame.height & !1;
        let (w, cw, ch) = (width as usize, (width / 2) as usize, (height / 2) as usize);

        let mut data = vec![0u8; w * height as usize + 2 * cw * ch];
        let (y_plane, uv) = data.split_at_mut(w * height as usize);
        let (u_plane, v_plane) = uv.split_at_mut(cw * ch);

        // Work is split into strips of whole row pairs (one chroma row each).
        let pairs_per = strip_pairs(ch, threads);
        std::thread::scope(|s| {
            let strips = y_plane
                .chunks_mut(pairs_per * 2 * w)
                .zip(u_plane.chunks_mut(pairs_per * cw))
                .zip(v_plane.chunks_mut(pairs_per * cw))
                .enumerate();
            for (i, ((ys, us), vs)) in strips {
                let first_pair = i * pairs_per;
                if pairs_per >= ch {
                    bgra_to_i420_rows(frame, w, first_pair, ys, us, vs); // one strip: no thread
                } else {
                    s.spawn(move || bgra_to_i420_rows(frame, w, first_pair, ys, us, vs));
                }
            }
        });

        I420Buffer {
            width,
            height,
            data,
        }
    }
}

/// How many threads to use for colour conversion: the CPU's parallelism,
/// capped at 8 (beyond that the strips are too thin to pay for themselves).
/// `ADDESK_CONV_THREADS` overrides it (for measurement).
fn worker_threads() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        if let Some(n) = std::env::var("ADDESK_CONV_THREADS").ok().and_then(|s| s.parse::<usize>().ok()) {
            return n.clamp(1, 64);
        }
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 8)
    })
}

/// Row pairs per strip so that `threads` strips cover `pairs` row pairs.
fn strip_pairs(pairs: usize, threads: usize) -> usize {
    pairs.div_ceil(threads.max(1)).max(1)
}

// Full-range BT.601 in 16.16 fixed point. The coefficients match the float
// formulas within rounding (and reproduce the unit-test values exactly: white
// -> 255/128/128, red -> 76/85/255); integer add/shift is several times faster
// than float + round. These are the hot paths on both ends.
const YR: i32 = 19595; // 0.299  * 65536
const YG: i32 = 38470; // 0.587  * 65536
const YB: i32 = 7471; //  0.114  * 65536
const UR: i32 = -11059; // -0.168736 * 65536
const UG: i32 = -21709; // -0.331264 * 65536
const UB: i32 = 32768; //   0.5      * 65536
const VR: i32 = 32768; //   0.5      * 65536
const VG: i32 = -27439; // -0.418688 * 65536
const VB: i32 = -5329; //  -0.081312 * 65536
const HALF: i32 = 1 << 15; // rounding for a >>16 shift

/// BGRA -> I420 for one strip of row pairs starting at `first_pair`.
fn bgra_to_i420_rows(
    frame: &Frame,
    w: usize,
    first_pair: usize,
    y_out: &mut [u8],
    u_out: &mut [u8],
    v_out: &mut [u8],
) {
    // Chroma is averaged over each 2x2 block: the four pixels' channels are
    // summed, and the divide-by-four folds into the shift (>>18) and offset.
    const CHALF: i32 = 1 << 17; // rounding for the combined >>18 shift
    const OFFSET: i32 = 128 << 18; // the +128 chroma bias, scaled for >>18
    let stride = frame.stride as usize;
    let cw = w / 2;
    let pairs = u_out.len() / cw.max(1);
    let src = &frame.data;

    for p in 0..pairs {
        let row0 = (first_pair + p) * 2 * stride;
        let row1 = row0 + stride;
        let (y0, y1) = y_out[p * 2 * w..(p * 2 + 2) * w].split_at_mut(w);
        for cx in 0..cw {
            let i0 = row0 + cx * 8;
            let i1 = row1 + cx * 8;
            let px = |i: usize| (src[i] as i32, src[i + 1] as i32, src[i + 2] as i32);
            let (b00, g00, r00) = px(i0);
            let (b01, g01, r01) = px(i0 + 4);
            let (b10, g10, r10) = px(i1);
            let (b11, g11, r11) = px(i1 + 4);
            let luma = |r: i32, g: i32, b: i32| ((YR * r + YG * g + YB * b + HALF) >> 16) as u8;
            y0[cx * 2] = luma(r00, g00, b00);
            y0[cx * 2 + 1] = luma(r01, g01, b01);
            y1[cx * 2] = luma(r10, g10, b10);
            y1[cx * 2 + 1] = luma(r11, g11, b11);
            let (r4, g4, b4) = (r00 + r01 + r10 + r11, g00 + g01 + g10 + g11, b00 + b01 + b10 + b11);
            let u = (UR * r4 + UG * g4 + UB * b4 + OFFSET + CHALF) >> 18;
            let v = (VR * r4 + VG * g4 + VB * b4 + OFFSET + CHALF) >> 18;
            u_out[p * cw + cx] = u.clamp(0, 255) as u8;
            v_out[p * cw + cx] = v.clamp(0, 255) as u8;
        }
    }
}

/// Converts I420 planes to a BGRA [`Frame`] (alpha forced opaque). Integer
/// fixed point, in parallel strips.
pub fn i420_planes_to_bgra(
    width: u32,
    height: u32,
    y_plane: &[u8],
    u_plane: &[u8],
    v_plane: &[u8],
    y_stride: usize,
    u_stride: usize,
    v_stride: usize,
) -> Frame {
    i420_planes_to_bgra_with(
        width,
        height,
        [y_plane, u_plane, v_plane],
        [y_stride, u_stride, v_stride],
        worker_threads(),
    )
}

/// [`i420_planes_to_bgra`] with an explicit thread count. The result does not
/// depend on `threads`.
pub fn i420_planes_to_bgra_with(
    width: u32,
    height: u32,
    planes: [&[u8]; 3],
    strides: [usize; 3],
    threads: usize,
) -> Frame {
    let (w, h) = (width as usize, height as usize);
    let mut data = vec![0u8; w * h * 4];
    // Strips of whole row pairs, so each strip owns its chroma rows.
    let pairs = h.div_ceil(2);
    let pairs_per = strip_pairs(pairs, threads);
    std::thread::scope(|s| {
        for (i, out) in data.chunks_mut(pairs_per * 2 * w * 4).enumerate() {
            let first_row = i * pairs_per * 2;
            if pairs_per >= pairs {
                i420_to_bgra_rows(w, first_row, planes, strides, out);
            } else {
                s.spawn(move || i420_to_bgra_rows(w, first_row, planes, strides, out));
            }
        }
    });
    Frame {
        width,
        height,
        stride: width * 4,
        data,
    }
}

/// I420 -> BGRA for the rows covered by `out`, starting at `first_row`.
fn i420_to_bgra_rows(
    w: usize,
    first_row: usize,
    [yp, up, vp]: [&[u8]; 3],
    [ys, us, vs]: [usize; 3],
    out: &mut [u8],
) {
    // Inverse full-range BT.601, 16.16 fixed point.
    const RV: i32 = 91881; //  1.402    * 65536
    const GU: i32 = 22554; //  0.344136 * 65536
    const GV: i32 = 46802; //  0.714136 * 65536
    const BU: i32 = 116130; // 1.772    * 65536
    let rows = out.len() / (w * 4);
    for r in 0..rows {
        let y = first_row + r;
        let yrow = &yp[y * ys..y * ys + w];
        let urow = &up[(y / 2) * us..];
        let vrow = &vp[(y / 2) * vs..];
        let orow = &mut out[r * w * 4..(r + 1) * w * 4];
        for x in 0..w {
            let yy = (yrow[x] as i32) << 16;
            let u = urow[x / 2] as i32 - 128;
            let v = vrow[x / 2] as i32 - 128;
            let o = x * 4;
            orow[o] = ((yy + BU * u + HALF) >> 16).clamp(0, 255) as u8;
            orow[o + 1] = ((yy - GU * u - GV * v + HALF) >> 16).clamp(0, 255) as u8;
            orow[o + 2] = ((yy + RV * v + HALF) >> 16).clamp(0, 255) as u8;
            orow[o + 3] = 255;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid_bgra(width: u32, height: u32, b: u8, g: u8, r: u8) -> Frame {
        let mut data = vec![0u8; (width * height * 4) as usize];
        for px in data.chunks_exact_mut(4) {
            px[0] = b;
            px[1] = g;
            px[2] = r;
            px[3] = 255;
        }
        Frame {
            width,
            height,
            stride: width * 4,
            data,
        }
    }

    #[test]
    fn white_maps_to_full_luma_neutral_chroma() {
        let f = solid_bgra(4, 4, 255, 255, 255);
        let i = I420Buffer::from_bgra(&f);
        assert_eq!(i.y_plane()[0], 255);
        assert_eq!(i.u_plane()[0], 128);
        assert_eq!(i.v_plane()[0], 128);
    }

    #[test]
    fn pure_red_has_known_yuv() {
        // Full-range BT.601: red (255,0,0) -> Y=76, U=85, V=255.
        let f = solid_bgra(4, 4, 0, 0, 255);
        let i = I420Buffer::from_bgra(&f);
        assert_eq!(i.y_plane()[0], 76);
        assert_eq!(i.u_plane()[0], 85);
        assert_eq!(i.v_plane()[0], 255);
    }

    #[test]
    fn round_trip_through_planes_is_close() {
        // A few solid colours survive BGRA -> I420 -> BGRA within rounding.
        for (b, g, r) in [(10, 200, 120), (0, 0, 0), (255, 255, 255), (30, 60, 90)] {
            let f = solid_bgra(8, 8, b, g, r);
            let i = I420Buffer::from_bgra(&f);
            let out = i420_planes_to_bgra(
                i.width,
                i.height,
                i.y_plane(),
                i.u_plane(),
                i.v_plane(),
                i.width as usize,
                i.chroma_width() as usize,
                i.chroma_width() as usize,
            );
            let o = &out.data[..4];
            assert!((o[0] as i32 - b as i32).abs() <= 3, "B off: {} vs {}", o[0], b);
            assert!((o[1] as i32 - g as i32).abs() <= 3, "G off: {} vs {}", o[1], g);
            assert!((o[2] as i32 - r as i32).abs() <= 3, "R off: {} vs {}", o[2], r);
        }
    }

    /// Deterministic noise: the worst case for strip boundaries.
    fn noise_bgra(width: u32, height: u32) -> Frame {
        let mut seed = 0x1234_5678u32;
        let mut data = vec![0u8; (width * height * 4) as usize];
        for b in data.iter_mut() {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (seed >> 24) as u8;
        }
        Frame {
            width,
            height,
            stride: width * 4,
            data,
        }
    }

    #[test]
    fn parallel_forward_conversion_matches_single_thread() {
        // Odd sizes too: the last row/column is dropped, strips must line up.
        for (w, h) in [(37, 23), (640, 362), (2560, 1440)] {
            let f = noise_bgra(w, h);
            let one = I420Buffer::from_bgra_with(&f, 1);
            for threads in [2, 3, 8] {
                let many = I420Buffer::from_bgra_with(&f, threads);
                assert_eq!((one.width, one.height), (many.width, many.height));
                assert!(one.data == many.data, "{w}x{h} differs with {threads} threads");
            }
        }
    }

    /// The previous float implementation, kept as the reference.
    fn float_reference(w: usize, h: usize, yp: &[u8], up: &[u8], vp: &[u8]) -> Vec<u8> {
        let clamp_u8 = |v: f32| v.round().clamp(0.0, 255.0) as u8;
        let mut out = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let yy = yp[y * w + x] as f32;
                let uu = up[(y / 2) * (w / 2) + x / 2] as f32 - 128.0;
                let vv = vp[(y / 2) * (w / 2) + x / 2] as f32 - 128.0;
                let o = (y * w + x) * 4;
                out[o] = clamp_u8(yy + 1.772 * uu);
                out[o + 1] = clamp_u8(yy - 0.344136 * uu - 0.714136 * vv);
                out[o + 2] = clamp_u8(yy + 1.402 * vv);
                out[o + 3] = 255;
            }
        }
        out
    }

    #[test]
    fn integer_inverse_matches_float_and_is_thread_independent() {
        let (w, h) = (322u32, 182u32);
        let yuv = I420Buffer::from_bgra(&noise_bgra(w, h));
        let planes = [yuv.y_plane(), yuv.u_plane(), yuv.v_plane()];
        let strides = [w as usize, (w / 2) as usize, (w / 2) as usize];
        let reference = float_reference(w as usize, h as usize, planes[0], planes[1], planes[2]);
        let one = i420_planes_to_bgra_with(w, h, planes, strides, 1);
        let worst = one
            .data
            .iter()
            .zip(&reference)
            .map(|(a, b)| (*a as i32 - *b as i32).abs())
            .max()
            .unwrap();
        assert!(worst <= 1, "integer inverse differs from float by {worst}");
        for threads in [2, 5, 8] {
            let many = i420_planes_to_bgra_with(w, h, planes, strides, threads);
            assert!(one.data == many.data, "differs with {threads} threads");
        }
    }
}
