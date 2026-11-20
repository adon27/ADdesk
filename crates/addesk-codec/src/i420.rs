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

#[inline]
fn clamp_u8(v: f32) -> u8 {
    v.round().clamp(0.0, 255.0) as u8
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
    /// dropping the last row or column if necessary.
    pub fn from_bgra(frame: &Frame) -> I420Buffer {
        let width = frame.width & !1;
        let height = frame.height & !1;
        let cw = width / 2;
        let ch = height / 2;
        let stride = frame.stride as usize;

        let mut data = vec![0u8; (width * height + 2 * cw * ch) as usize];
        let (y_plane, uv) = data.split_at_mut((width * height) as usize);
        let (u_plane, v_plane) = uv.split_at_mut((cw * ch) as usize);

        // Full-range BT.601 in 16.16 fixed point. The coefficients are chosen so
        // the results match the float formulas within rounding (and reproduce the
        // unit-test values exactly: white -> 255/128/128, red -> 76/85/255), but
        // the per-pixel work is now integer add/shift instead of float + round,
        // which is several times faster. This is the hot path on the host.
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

        let w = width as usize;

        // Luma, per pixel.
        for y in 0..height as usize {
            let row = y * stride;
            let out = y * w;
            for x in 0..w {
                let i = row + x * 4;
                let b = frame.data[i] as i32;
                let g = frame.data[i + 1] as i32;
                let r = frame.data[i + 2] as i32;
                y_plane[out + x] = ((YR * r + YG * g + YB * b + HALF) >> 16) as u8;
            }
        }

        // Chroma, averaged over each 2x2 block. We sum the four pixels' channels
        // and fold the divide-by-four into the shift (>>18) and the 128 offset.
        const CHALF: i32 = 1 << 17; // rounding for the combined >>18 shift
        const OFFSET: i32 = 128 << 18; // the +128 chroma bias, scaled for >>18
        let cw_us = cw as usize;
        for cy in 0..ch as usize {
            let row0 = (cy * 2) * stride;
            let row1 = row0 + stride;
            for cx in 0..cw_us {
                let i0 = row0 + cx * 2 * 4;
                let i1 = row1 + cx * 2 * 4;
                let b4 = frame.data[i0] as i32
                    + frame.data[i0 + 4] as i32
                    + frame.data[i1] as i32
                    + frame.data[i1 + 4] as i32;
                let g4 = frame.data[i0 + 1] as i32
                    + frame.data[i0 + 5] as i32
                    + frame.data[i1 + 1] as i32
                    + frame.data[i1 + 5] as i32;
                let r4 = frame.data[i0 + 2] as i32
                    + frame.data[i0 + 6] as i32
                    + frame.data[i1 + 2] as i32
                    + frame.data[i1 + 6] as i32;
                let u = (UR * r4 + UG * g4 + UB * b4 + OFFSET + CHALF) >> 18;
                let v = (VR * r4 + VG * g4 + VB * b4 + OFFSET + CHALF) >> 18;
                u_plane[cy * cw_us + cx] = u.clamp(0, 255) as u8;
                v_plane[cy * cw_us + cx] = v.clamp(0, 255) as u8;
            }
        }

        I420Buffer {
            width,
            height,
            data,
        }
    }
}

/// Converts I420 planes to a BGRA [`Frame`] (alpha forced opaque).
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
    let mut data = vec![0u8; (width * height * 4) as usize];
    for y in 0..height as usize {
        for x in 0..width as usize {
            let yy = y_plane[y * y_stride + x] as f32;
            let uu = u_plane[(y / 2) * u_stride + (x / 2)] as f32 - 128.0;
            let vv = v_plane[(y / 2) * v_stride + (x / 2)] as f32 - 128.0;
            let r = yy + 1.402 * vv;
            let g = yy - 0.344136 * uu - 0.714136 * vv;
            let b = yy + 1.772 * uu;
            let o = (y * width as usize + x) * 4;
            data[o] = clamp_u8(b);
            data[o + 1] = clamp_u8(g);
            data[o + 2] = clamp_u8(r);
            data[o + 3] = 255;
        }
    }
    Frame {
        width,
        height,
        stride: width * 4,
        data,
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
}
