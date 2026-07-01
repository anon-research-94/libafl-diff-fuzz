//! Output comparison strategies.
//!
//! Used by DiffProcessExecutor to decide whether cond4 (output differs) fired.
//! Strategies are controlled by `output.comparison` in runtime_config.toml:
//!
//! - `none`  — no output files; cond4 never fires
//! - `file`  — format-aware comparison (MP4, PNG, PPM) with byte-for-byte fallback
//! - `dir`   — compare two directories using per-file format-aware comparison
//!
//! An optional `diff_command` overrides the built-in comparers; on error it falls
//! back to the built-in format-aware comparer, then to byte-for-byte.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// Returns true when the outputs produced by v1 and v2 differ in a way that
/// should count as a divergence (cond4).
pub trait OutputComparer: Send + Sync {
    fn outputs_differ(&self, v1_path: &Path, v2_path: &Path) -> bool;
}

// ── NoneComparer ─────────────────────────────────────────────────────────────

/// No output comparison: cond4 never fires.
pub struct NoneComparer;

impl OutputComparer for NoneComparer {
    fn outputs_differ(&self, _v1: &Path, _v2: &Path) -> bool {
        false
    }
}

// ── SmartFileComparer ────────────────────────────────────────────────────────

/// Format-aware single-file comparison.  Selects comparison strategy based on
/// file extension: MP4/M4S, PNG, PPM/PGM/PBM, and MPD get format-specific
/// handling that ignores timestamps and metadata; unknown extensions fall back
/// to byte-for-byte.
pub struct SmartFileComparer {
    extension: String,
}

impl SmartFileComparer {
    pub fn new(extension: &str) -> Self {
        Self {
            extension: extension.to_ascii_lowercase(),
        }
    }
}

impl OutputComparer for SmartFileComparer {
    fn outputs_differ(&self, v1: &Path, v2: &Path) -> bool {
        smart_compare_files(v1, v2, &self.extension)
    }
}

// ── SmartDirComparer ─────────────────────────────────────────────────────────

/// Compare two output directories: sorted filename list must match, and every
/// corresponding file is compared using format-aware comparison (detecting the
/// format from each file's actual extension).
pub struct SmartDirComparer;

impl OutputComparer for SmartDirComparer {
    fn outputs_differ(&self, v1_dir: &Path, v2_dir: &Path) -> bool {
        match (collect_files(v1_dir), collect_files(v2_dir)) {
            (Ok(mut a), Ok(mut b)) => {
                a.sort();
                b.sort();
                if a.len() != b.len() {
                    return true;
                }
                for (fa, fb) in a.iter().zip(b.iter()) {
                    if fa.file_name() != fb.file_name() {
                        return true;
                    }
                    // Detect format from the actual file extension.
                    let ext = fa
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if smart_compare_files(fa, fb, &ext) {
                        return true;
                    }
                }
                false
            }
            _ => true,
        }
    }
}

// ── ExternalComparer ─────────────────────────────────────────────────────────

/// Runs an external diff command.  Follows the `diff` exit code convention:
/// 0 = same, 1 = different, 2+ = error.  On error (or exec failure), falls back
/// to the built-in format-aware comparer for `extension`, then to byte-for-byte.
pub struct ExternalComparer {
    command: String,
    extension: String,
    timeout_ms: u64,
}

impl ExternalComparer {
    pub fn new(command: &str, extension: &str, timeout_ms: u64) -> Self {
        Self {
            command: command.to_owned(),
            extension: extension.to_ascii_lowercase(),
            timeout_ms,
        }
    }
}

impl OutputComparer for ExternalComparer {
    fn outputs_differ(&self, v1: &Path, v2: &Path) -> bool {
        let child = Command::new(&self.command)
            .arg(v1.as_os_str())
            .arg(v2.as_os_str())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();

        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "[output_diff] diff_command failed to execute: {e}; \
                     falling back to built-in comparer"
                );
                return smart_compare_files(v1, v2, &self.extension);
            }
        };

        // Poll with timeout.
        let deadline = std::time::Instant::now() + Duration::from_millis(self.timeout_ms);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break None,
            }
        };

        match status {
            Some(s) => match s.code() {
                Some(0) => false,
                Some(1) => true,
                Some(code) => {
                    eprintln!(
                        "[output_diff] diff_command exited with code {code} (error); \
                         falling back to built-in comparer"
                    );
                    smart_compare_files(v1, v2, &self.extension)
                }
                None => {
                    eprintln!(
                        "[output_diff] diff_command killed by signal; \
                         falling back to built-in comparer"
                    );
                    smart_compare_files(v1, v2, &self.extension)
                }
            },
            None => {
                eprintln!(
                    "[output_diff] diff_command timed out; \
                     falling back to built-in comparer"
                );
                smart_compare_files(v1, v2, &self.extension)
            }
        }
    }
}

// ── Format-aware comparison dispatch ─────────────────────────────────────────

/// Compare two files using format-aware comparison based on `extension`.
/// Falls back to byte-for-byte for unknown extensions or on parse error.
fn smart_compare_files(v1: &Path, v2: &Path, extension: &str) -> bool {
    match (std::fs::read(v1), std::fs::read(v2)) {
        (Ok(a), Ok(b)) => smart_compare_bytes(&a, &b, extension),
        // Both sides failed to produce output → consistent, not a divergence.
        // Without this, every input that fails decoding on both binaries fires cond4.
        (Err(_), Err(_)) => false,
        // Exactly one side produced output → genuine asymmetric divergence.
        _ => true,
    }
}

/// Compare two byte buffers using format-aware comparison.
/// Returns true if they differ semantically.
fn smart_compare_bytes(a: &[u8], b: &[u8], extension: &str) -> bool {
    match extension {
        "mp4" | "m4s" => compare_mp4(a, b),
        "png" => compare_png(a, b),
        "ppm" | "pgm" | "pbm" => compare_ppm(a, b),
        "mpd" => compare_mpd(a, b),
        _ => a != b,
    }
}

// ── MP4/M4S comparison ───────────────────────────────────────────────────────

/// Compare two MP4/M4S files, ignoring timestamps in mvhd/tkhd/mdhd atoms.
/// Falls back to byte-for-byte on parse error.
fn compare_mp4(a: &[u8], b: &[u8]) -> bool {
    match (normalize_mp4(a), normalize_mp4(b)) {
        (Some(na), Some(nb)) => na != nb,
        _ => a != b,
    }
}

/// Normalize an MP4 file by zeroing out timestamp fields in metadata atoms.
/// Returns None if the atom tree cannot be parsed.
fn normalize_mp4(data: &[u8]) -> Option<Vec<u8>> {
    let mut buf = data.to_vec();
    let len = buf.len();
    normalize_mp4_atoms(&mut buf, 0, len)?;
    Some(buf)
}

/// Container atom types whose payload is a sequence of child atoms.
const MP4_CONTAINER_TYPES: &[&[u8; 4]] = &[
    b"moov", b"trak", b"mdia", b"minf", b"stbl", b"dinf",
    b"mvex", b"moof", b"traf", b"edts", b"udta", b"sinf",
    b"schi", b"ipro",
];

/// Timestamp atom types where we zero creation_time and modification_time.
const MP4_TIMESTAMP_TYPES: &[&[u8; 4]] = &[b"mvhd", b"tkhd", b"mdhd"];

/// Walk the atom tree in `buf[start..end]`, zeroing timestamp fields in-place.
fn normalize_mp4_atoms(buf: &mut [u8], start: usize, end: usize) -> Option<()> {
    let mut pos = start;
    while pos + 8 <= end {
        let size = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        let atom_type: [u8; 4] = [buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]];

        let (header_len, atom_size) = if size == 1 {
            // 64-bit extended size.
            if pos + 16 > end {
                return None;
            }
            let ext = u64::from_be_bytes([
                buf[pos + 8], buf[pos + 9], buf[pos + 10], buf[pos + 11],
                buf[pos + 12], buf[pos + 13], buf[pos + 14], buf[pos + 15],
            ]) as usize;
            (16, ext)
        } else if size == 0 {
            // Atom extends to end of enclosing scope.
            (8, end - pos)
        } else {
            (8, size)
        };

        if atom_size < header_len || pos + atom_size > end {
            return None;
        }

        let payload_start = pos + header_len;
        let atom_end = pos + atom_size;

        if MP4_CONTAINER_TYPES.iter().any(|t| t[..] == atom_type) {
            normalize_mp4_atoms(buf, payload_start, atom_end)?;
        } else if MP4_TIMESTAMP_TYPES.iter().any(|t| t[..] == atom_type) {
            zero_mp4_timestamps(buf, payload_start, atom_end);
        }

        pos = atom_end;
    }
    Some(())
}

/// Zero the creation_time and modification_time fields in an mvhd/tkhd/mdhd atom.
/// Payload layout: [version: 1B][flags: 3B][creation_time][modification_time]...
fn zero_mp4_timestamps(buf: &mut [u8], payload_start: usize, payload_end: usize) {
    if payload_start >= payload_end {
        return;
    }
    let version = buf[payload_start];
    let ts_start = payload_start + 4; // skip version(1) + flags(3)
    match version {
        0 => {
            // 4-byte timestamps: creation_time at +4, modification_time at +8.
            let ts_end = ts_start + 8;
            if ts_end <= payload_end {
                buf[ts_start..ts_end].fill(0);
            }
        }
        1 => {
            // 8-byte timestamps: creation_time at +4, modification_time at +12.
            let ts_end = ts_start + 16;
            if ts_end <= payload_end {
                buf[ts_start..ts_end].fill(0);
            }
        }
        _ => {} // Unknown version; leave untouched.
    }
}

// ── PNG comparison ───────────────────────────────────────────────────────────

const PNG_SIGNATURE: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

/// Essential PNG chunk types that define the image content.
const PNG_ESSENTIAL_CHUNKS: &[&[u8; 4]] = &[b"IHDR", b"PLTE", b"IDAT", b"tRNS", b"IEND"];

/// Compare two PNG files by their essential chunks (IHDR, PLTE, IDAT, tRNS, IEND),
/// ignoring metadata chunks (tIME, tEXt, gAMA, etc.).
/// Falls back to byte-for-byte on parse error.
fn compare_png(a: &[u8], b: &[u8]) -> bool {
    match (extract_png_essential(a), extract_png_essential(b)) {
        (Some(ea), Some(eb)) => ea != eb,
        _ => a != b,
    }
}

/// Extract essential chunks from a PNG file as a list of (type, data) pairs.
fn extract_png_essential(data: &[u8]) -> Option<Vec<([u8; 4], Vec<u8>)>> {
    if data.len() < 8 || data[..8] != PNG_SIGNATURE {
        return None;
    }
    let mut chunks = Vec::new();
    let mut pos = 8;
    while pos + 12 <= data.len() {
        let length = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let chunk_type: [u8; 4] = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let data_start = pos + 8;
        let data_end = data_start + length;
        // +4 for CRC after chunk data.
        let chunk_end = data_end + 4;
        if chunk_end > data.len() {
            return None;
        }
        if PNG_ESSENTIAL_CHUNKS.iter().any(|t| t[..] == chunk_type) {
            chunks.push((chunk_type, data[data_start..data_end].to_vec()));
        }
        pos = chunk_end;
    }
    Some(chunks)
}

// ── PPM/PGM/PBM comparison ──────────────────────────────────────────────────

/// Compare two PPM/PGM/PBM files, ignoring comment lines in the header.
/// Falls back to byte-for-byte on parse error.
fn compare_ppm(a: &[u8], b: &[u8]) -> bool {
    match (normalize_ppm(a), normalize_ppm(b)) {
        (Some(na), Some(nb)) => na != nb,
        _ => a != b,
    }
}

/// Normalize a PPM/PGM/PBM file by stripping comment lines from the header.
/// Returns (magic, width, height, maxval_if_applicable, pixel_data).
fn normalize_ppm(data: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    let len = data.len();

    // Parse magic (P1-P6).
    let magic = read_ppm_token(data, &mut pos)?;
    if magic.len() != 2 || magic[0] != b'P' || !(b'1'..=b'6').contains(&magic[1]) {
        return None;
    }
    let has_maxval = magic[1] != b'1' && magic[1] != b'4'; // P1/P4 have no maxval

    // Parse width.
    let width = read_ppm_token(data, &mut pos)?;
    // Parse height.
    let height = read_ppm_token(data, &mut pos)?;
    // Parse maxval (if applicable).
    let maxval = if has_maxval {
        Some(read_ppm_token(data, &mut pos)?)
    } else {
        None
    };

    // After the last header token, exactly one whitespace char precedes pixel data.
    if pos >= len {
        return None;
    }
    // Skip exactly one whitespace character (per PPM spec).
    if data[pos].is_ascii_whitespace() {
        pos += 1;
    }

    // Build normalized output: header tokens separated by single space, then pixel data.
    let mut result = Vec::with_capacity(len);
    result.extend_from_slice(&magic);
    result.push(b' ');
    result.extend_from_slice(&width);
    result.push(b' ');
    result.extend_from_slice(&height);
    if let Some(ref mv) = maxval {
        result.push(b' ');
        result.extend_from_slice(mv);
    }
    result.push(b'\n');
    // Append remaining pixel data as-is.
    if pos <= len {
        result.extend_from_slice(&data[pos..]);
    }
    Some(result)
}

/// Read the next non-comment token from PPM header data, skipping whitespace
/// and `# ...` comment lines.
fn read_ppm_token(data: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = data.len();
    loop {
        // Skip whitespace.
        while *pos < len && data[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos >= len {
            return None;
        }
        // Skip comment lines.
        if data[*pos] == b'#' {
            while *pos < len && data[*pos] != b'\n' {
                *pos += 1;
            }
            continue;
        }
        break;
    }
    // Read non-whitespace token.
    let start = *pos;
    while *pos < len && !data[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if *pos == start {
        return None;
    }
    Some(data[start..*pos].to_vec())
}

// ── MPD comparison ──────────────────────────────────────────────────────────

/// Time-varying XML attributes in a DASH MPD manifest that we clear before
/// comparing. `availabilityStartTime` and `publishTime` are wall-clock values
/// set from the system clock at MPD generation, so two identical runs of the
/// same packager produce different bytes.
const MPD_TIME_ATTRIBUTES: &[&str] = &["availabilityStartTime", "publishTime"];

/// Compare two MPD (MPEG-DASH manifest) files, ignoring wall-clock timestamp
/// attributes. Falls back to byte-for-byte on UTF-8 parse error.
fn compare_mpd(a: &[u8], b: &[u8]) -> bool {
    match (normalize_mpd(a), normalize_mpd(b)) {
        (Some(na), Some(nb)) => na != nb,
        _ => a != b,
    }
}

/// Zero-length the value of every known time-varying XML attribute in the MPD.
/// Works by string substitution: for each `attr="...value..."` occurrence, the
/// value between the quotes is removed.  Returns None if the bytes are not UTF-8.
fn normalize_mpd(data: &[u8]) -> Option<Vec<u8>> {
    let mut text = std::str::from_utf8(data).ok()?.to_string();
    for attr in MPD_TIME_ATTRIBUTES {
        let search = format!(r#"{}=""#, attr);
        let mut cursor = 0;
        while let Some(rel) = text[cursor..].find(&search) {
            let value_start = cursor + rel + search.len();
            if let Some(end_rel) = text[value_start..].find('"') {
                let value_end = value_start + end_rel;
                text.replace_range(value_start..value_end, "");
                cursor = value_start;
            } else {
                // Unterminated attribute value — give up and let byte-for-byte decide.
                return None;
            }
        }
    }
    Some(text.into_bytes())
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn collect_files(dir: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    if !dir.exists() {
        return Ok(files);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    Ok(files)
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Build a minimal MP4 file with a single mvhd atom inside a moov container.
    fn build_mp4_with_timestamp(creation_time: u32, modification_time: u32, mdat: &[u8]) -> Vec<u8> {
        // mvhd atom (version 0): 8 (header) + 4 (ver+flags) + 4 (ctime) + 4 (mtime)
        //   + 4 (timescale) + 4 (duration) = 28 bytes total
        let mvhd_size: u32 = 28;
        let mut mvhd = Vec::new();
        mvhd.extend_from_slice(&mvhd_size.to_be_bytes());
        mvhd.extend_from_slice(b"mvhd");
        mvhd.push(0); // version 0
        mvhd.extend_from_slice(&[0, 0, 0]); // flags
        mvhd.extend_from_slice(&creation_time.to_be_bytes());
        mvhd.extend_from_slice(&modification_time.to_be_bytes());
        mvhd.extend_from_slice(&1000u32.to_be_bytes()); // timescale
        mvhd.extend_from_slice(&0u32.to_be_bytes()); // duration

        // moov container
        let moov_size = (8 + mvhd.len()) as u32;
        let mut moov = Vec::new();
        moov.extend_from_slice(&moov_size.to_be_bytes());
        moov.extend_from_slice(b"moov");
        moov.extend_from_slice(&mvhd);

        // mdat atom
        let mdat_size = (8 + mdat.len()) as u32;
        let mut result = Vec::new();
        // ftyp atom (minimal)
        let ftyp = b"\x00\x00\x00\x14ftypmp41\x00\x00\x00\x00mp41";
        result.extend_from_slice(ftyp);
        result.extend_from_slice(&moov);
        result.extend_from_slice(&mdat_size.to_be_bytes());
        result.extend_from_slice(b"mdat");
        result.extend_from_slice(mdat);
        result
    }

    #[test]
    fn mp4_same_content_different_timestamps() {
        let a = build_mp4_with_timestamp(1000, 2000, b"hello media data");
        let b = build_mp4_with_timestamp(9999, 8888, b"hello media data");
        assert!(!compare_mp4(&a, &b), "should be equal after timestamp normalization");
    }

    #[test]
    fn mp4_different_content() {
        let a = build_mp4_with_timestamp(1000, 2000, b"content A");
        let b = build_mp4_with_timestamp(1000, 2000, b"content B");
        assert!(compare_mp4(&a, &b), "different mdat should be flagged");
    }

    #[test]
    fn mp4_malformed_falls_back() {
        let a = b"not an mp4 file at all";
        let b = b"not an mp4 file at all";
        assert!(!compare_mp4(a, b), "identical malformed files should compare as equal via fallback");
    }

    #[test]
    fn mp4_malformed_different_falls_back() {
        let a = b"not an mp4 AAA";
        let b = b"not an mp4 BBB";
        assert!(compare_mp4(a, b), "different malformed files should compare as different via fallback");
    }

    /// Build a minimal PNG with given IDAT data and optional tEXt metadata.
    fn build_png(idat_data: &[u8], text_chunk: Option<&[u8]>) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&PNG_SIGNATURE);

        // IHDR: 13 bytes of data (width=1, height=1, bit_depth=8, color_type=2, etc.)
        let ihdr_data = [
            0, 0, 0, 1, // width
            0, 0, 0, 1, // height
            8,           // bit depth
            2,           // color type (RGB)
            0, 0, 0,     // compression, filter, interlace
        ];
        write_png_chunk(&mut buf, b"IHDR", &ihdr_data);

        if let Some(txt) = text_chunk {
            write_png_chunk(&mut buf, b"tEXt", txt);
        }

        write_png_chunk(&mut buf, b"IDAT", idat_data);
        write_png_chunk(&mut buf, b"IEND", &[]);
        buf
    }

    fn write_png_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(chunk_type);
        buf.extend_from_slice(data);
        // CRC placeholder (4 bytes) — our comparer doesn't check CRC.
        buf.extend_from_slice(&[0, 0, 0, 0]);
    }

    #[test]
    fn png_same_pixels_different_metadata() {
        let a = build_png(b"pixel_data_here", Some(b"Software\0ImageMagick 7.0"));
        let b = build_png(b"pixel_data_here", Some(b"Software\0ImageMagick 7.1"));
        assert!(!compare_png(&a, &b), "same IDAT, different tEXt should be equal");
    }

    #[test]
    fn png_same_pixels_one_has_metadata() {
        let a = build_png(b"pixel_data_here", None);
        let b = build_png(b"pixel_data_here", Some(b"Comment\0test"));
        assert!(!compare_png(&a, &b), "same IDAT, metadata vs none should be equal");
    }

    #[test]
    fn png_different_pixels() {
        let a = build_png(b"pixel_data_A", None);
        let b = build_png(b"pixel_data_B", None);
        assert!(compare_png(&a, &b), "different IDAT should be flagged");
    }

    #[test]
    fn png_malformed_identical() {
        let a = b"not a png file";
        let b = b"not a png file";
        assert!(!compare_png(a, b), "identical malformed should compare equal via fallback");
    }

    #[test]
    fn ppm_same_pixels_different_comments() {
        let a = b"P6\n# Generated by ImageMagick 7.0\n2 2\n255\n\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
        let b = b"P6\n# Generated by ImageMagick 7.1\n2 2\n255\n\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
        assert!(!compare_ppm(a, b), "same pixels, different comments should be equal");
    }

    #[test]
    fn ppm_different_pixels() {
        let a = b"P6\n2 2\n255\n\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
        let b = b"P6\n2 2\n255\n\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6\xf5\xf4";
        assert!(compare_ppm(a, b), "different pixel data should be flagged");
    }

    #[test]
    fn ppm_no_comments_same() {
        let a = b"P6\n2 2\n255\n\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
        let b = b"P6\n2 2\n255\n\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c";
        assert!(!compare_ppm(a, b), "identical PPMs should compare equal");
    }

    #[test]
    fn smart_dispatch_unknown_extension() {
        // Unknown extension should fall through to byte-for-byte.
        assert!(!smart_compare_bytes(b"hello", b"hello", "xyz"));
        assert!(smart_compare_bytes(b"hello", b"world", "xyz"));
    }

    #[test]
    fn mpd_same_content_different_timestamps() {
        let a = br#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"
     profiles="urn:mpeg:dash:profile:isoff-on-demand:2011"
     type="static"
     availabilityStartTime="2024-01-15T10:30:00Z"
     publishTime="2024-01-15T10:30:15Z">
  <Period><AdaptationSet><Representation id="a"/></AdaptationSet></Period>
</MPD>"#;
        let b = br#"<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011"
     profiles="urn:mpeg:dash:profile:isoff-on-demand:2011"
     type="static"
     availabilityStartTime="2026-04-24T18:00:00Z"
     publishTime="2026-04-24T18:00:42Z">
  <Period><AdaptationSet><Representation id="a"/></AdaptationSet></Period>
</MPD>"#;
        assert!(!compare_mpd(a, b), "MPDs differing only in timestamp attrs should compare equal");
    }

    #[test]
    fn mpd_different_representation_id() {
        let a = br#"<MPD availabilityStartTime="2024-01-15T10:30:00Z" publishTime="2024-01-15T10:30:15Z">
  <Period><AdaptationSet><Representation id="a"/></AdaptationSet></Period>
</MPD>"#;
        let b = br#"<MPD availabilityStartTime="2024-01-15T10:30:00Z" publishTime="2024-01-15T10:30:15Z">
  <Period><AdaptationSet><Representation id="b"/></AdaptationSet></Period>
</MPD>"#;
        assert!(compare_mpd(a, b), "genuine content change (id attr) should be flagged");
    }

    #[test]
    fn mpd_multiple_occurrences_handled() {
        // A later publishTime occurrence must also be stripped.
        let a = br#"<MPD publishTime="A" publishTime="B">x</MPD>"#;
        let b = br#"<MPD publishTime="C" publishTime="D">x</MPD>"#;
        assert!(!compare_mpd(a, b), "all occurrences of publishTime should be normalized");
    }

    #[test]
    fn mpd_unterminated_attr_falls_back() {
        let a = br#"<MPD availabilityStartTime="broken>stuff"#;
        let b = br#"<MPD availabilityStartTime="broken>stuff"#;
        // Normalizer returns None (unterminated quote) → byte-for-byte fallback → equal.
        assert!(!compare_mpd(a, b));
    }

    #[test]
    fn mpd_non_utf8_falls_back() {
        let a = b"\x80\x81\x82 not utf-8";
        let b = b"\x80\x81\x82 not utf-8";
        // Normalizer returns None (not UTF-8) → byte-for-byte fallback → equal.
        assert!(!compare_mpd(a, b));
    }

    #[test]
    fn mpd_dispatched_via_smart_compare() {
        let a = br#"<MPD publishTime="2024-01-15T10:30:15Z" />"#.to_vec();
        let b = br#"<MPD publishTime="2099-12-31T23:59:59Z" />"#.to_vec();
        assert!(!smart_compare_bytes(&a, &b, "mpd"));
    }

    #[test]
    fn smart_file_comparer_with_tempfiles() {
        let dir = std::env::temp_dir().join("dfw_test_smart_file");
        let _ = fs::create_dir_all(&dir);
        let v1 = dir.join("v1.ppm");
        let v2 = dir.join("v2.ppm");
        fs::write(&v1, b"P6\n# comment A\n1 1\n255\n\xff\x00\x00").unwrap();
        fs::write(&v2, b"P6\n# comment B\n1 1\n255\n\xff\x00\x00").unwrap();
        let comparer = SmartFileComparer::new("ppm");
        assert!(!comparer.outputs_differ(&v1, &v2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn smart_dir_comparer_with_tempfiles() {
        let base = std::env::temp_dir().join("dfw_test_smart_dir");
        let d1 = base.join("v1");
        let d2 = base.join("v2");
        let _ = fs::create_dir_all(&d1);
        let _ = fs::create_dir_all(&d2);

        // Write MP4 files with different timestamps but same content.
        let mp4_a = build_mp4_with_timestamp(100, 200, b"segment data");
        let mp4_b = build_mp4_with_timestamp(999, 888, b"segment data");
        fs::write(d1.join("seg1.mp4"), &mp4_a).unwrap();
        fs::write(d2.join("seg1.mp4"), &mp4_b).unwrap();

        let comparer = SmartDirComparer;
        assert!(!comparer.outputs_differ(&d1, &d2));
        let _ = fs::remove_dir_all(&base);
    }

    // ── ExternalComparer tests ───────────────────────────────────────────

    /// Helper: write two MP4 files with different timestamps but same content.
    /// Returns (dir, v1_path, v2_path).
    fn write_mp4_pair(name: &str, same_content: bool) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("dfw_test_ext_{name}"));
        let _ = fs::create_dir_all(&dir);
        let v1 = dir.join("v1.mp4");
        let v2 = dir.join("v2.mp4");
        let content_b = if same_content { b"same media data" as &[u8] } else { b"DIFFERENT data!" };
        fs::write(&v1, build_mp4_with_timestamp(100, 200, b"same media data")).unwrap();
        fs::write(&v2, build_mp4_with_timestamp(999, 888, content_b)).unwrap();
        (dir, v1, v2)
    }

    #[test]
    fn external_exit_0_means_same() {
        let (dir, v1, v2) = write_mp4_pair("exit0", true);
        // "true" always exits 0.
        let comparer = ExternalComparer::new("true", "mp4", 5000);
        assert!(!comparer.outputs_differ(&v1, &v2), "exit 0 should mean same");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_exit_1_means_different() {
        let (dir, v1, v2) = write_mp4_pair("exit1", true);
        // "false" always exits 1.
        let comparer = ExternalComparer::new("false", "mp4", 5000);
        assert!(comparer.outputs_differ(&v1, &v2), "exit 1 should mean different");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_exit_2_falls_back_to_builtin_mp4() {
        // Command exits 2 (error) → should fall back to built-in MP4 comparer.
        // Files have different timestamps but same content → built-in says "same".
        let (dir, v1, v2) = write_mp4_pair("exit2_mp4", true);
        // We need "sh -c 'exit 2'" but ExternalComparer passes v1/v2 as args, not -c.
        // Instead, write a tiny script that exits 2.
        let script = dir.join("diff_error.sh");
        fs::write(&script, "#!/bin/sh\nexit 2\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let comparer = ExternalComparer::new(
            script.to_str().unwrap(), "mp4", 5000,
        );
        assert!(
            !comparer.outputs_differ(&v1, &v2),
            "exit 2 with mp4 extension should fall back to built-in MP4 comparer \
             which normalizes timestamps → same"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_exit_2_falls_back_to_builtin_mp4_different() {
        // Command exits 2 → falls back to built-in MP4 comparer.
        // Files have genuinely different mdat content → built-in says "different".
        let (dir, v1, v2) = write_mp4_pair("exit2_mp4_diff", false);
        let script = dir.join("diff_error.sh");
        fs::write(&script, "#!/bin/sh\nexit 2\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let comparer = ExternalComparer::new(
            script.to_str().unwrap(), "mp4", 5000,
        );
        assert!(
            comparer.outputs_differ(&v1, &v2),
            "exit 2 with different mdat should fall back to built-in → different"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_exit_2_falls_back_to_bytewise_for_unknown_ext() {
        // Command exits 2 → extension is "xyz" (no built-in) → byte-for-byte.
        // Files are MP4s with different timestamps → byte-for-byte sees them as different.
        let (dir, v1, v2) = write_mp4_pair("exit2_unknown", true);
        let script = dir.join("diff_error.sh");
        fs::write(&script, "#!/bin/sh\nexit 2\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let comparer = ExternalComparer::new(
            script.to_str().unwrap(), "xyz", 5000,
        );
        assert!(
            comparer.outputs_differ(&v1, &v2),
            "exit 2 with unknown extension should fall back to byte-for-byte → \
             different (timestamps not normalized)"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn smart_compare_files_both_missing_is_not_divergent() {
        let dir = std::env::temp_dir().join("dfw_test_both_missing");
        let _ = fs::create_dir_all(&dir);
        let v1 = dir.join("nope_v1.wav");
        let v2 = dir.join("nope_v2.wav");
        // Neither file exists: both binaries failed to produce output.
        assert!(
            !smart_compare_files(&v1, &v2, "wav"),
            "both files missing → consistent, not divergent"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn smart_compare_files_one_missing_is_divergent() {
        let dir = std::env::temp_dir().join("dfw_test_one_missing");
        let _ = fs::create_dir_all(&dir);
        let v1 = dir.join("v1.wav");
        let v2 = dir.join("nope_v2.wav");
        fs::write(&v1, b"RIFF....WAVE").unwrap();
        assert!(
            smart_compare_files(&v1, &v2, "wav"),
            "only v1 produced output → asymmetric divergence"
        );
        let v1b = dir.join("nope_v1b.wav");
        let v2b = dir.join("v2.wav");
        fs::write(&v2b, b"RIFF....WAVE").unwrap();
        assert!(
            smart_compare_files(&v1b, &v2b, "wav"),
            "only v2 produced output → asymmetric divergence"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_command_not_found_falls_back_to_builtin() {
        // Non-existent command → exec failure → fall back to built-in MP4 comparer.
        let (dir, v1, v2) = write_mp4_pair("notfound", true);
        let comparer = ExternalComparer::new(
            "/nonexistent/command/that/does/not/exist", "mp4", 5000,
        );
        assert!(
            !comparer.outputs_differ(&v1, &v2),
            "exec failure with mp4 extension should fall back to built-in → same"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
