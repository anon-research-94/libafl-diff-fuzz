//! Coverage edge-set dump helpers.
//!
//! An AFL coverage bitmap is a byte array; index = edge id, byte != 0 means
//! the edge executed (the value is a hit count we deliberately discard here).
//! We store the sparse *edge set* — sorted unique indices of non-zero bytes —
//! because it's ~10x smaller than the raw bitmap and directly answers "which
//! edges did this input execute", which is what the offline seed-vs-finding
//! comparison needs.

use std::io;
use std::path::Path;

/// Return the sorted indices of all non-zero bytes in `bitmap`.
pub fn extract_edges(bitmap: &[u8]) -> Vec<u32> {
    bitmap
        .iter()
        .enumerate()
        .filter_map(|(i, &b)| if b != 0 { Some(i as u32) } else { None })
        .collect()
}

/// Write a coverage sidecar JSON: {"v1": [...], "v2": [...], "map_size": N}.
/// Edge lists are written as-is (callers pass already-sorted sets from
/// `extract_edges`). Hand-rolled JSON to avoid a serde_json dependency for
/// this one tiny file; the integers need no escaping.
pub fn write_cov_json(
    path: &Path,
    v1_edges: &[u32],
    v2_edges: &[u32],
    map_size: usize,
) -> io::Result<()> {
    let mut s = String::with_capacity(v1_edges.len() * 6 + v2_edges.len() * 6 + 32);
    s.push_str("{\"v1\":[");
    push_csv(&mut s, v1_edges);
    s.push_str("],\"v2\":[");
    push_csv(&mut s, v2_edges);
    s.push_str("],\"map_size\":");
    s.push_str(&map_size.to_string());
    s.push('}');
    std::fs::write(path, s)
}

fn push_csv(s: &mut String, xs: &[u32]) {
    for (i, x) in xs.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&x.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_edges_empty_bitmap() {
        assert_eq!(extract_edges(&[0, 0, 0, 0]), Vec::<u32>::new());
    }

    #[test]
    fn extract_edges_picks_nonzero_indices_sorted() {
        // indices 1, 3, 4 are non-zero
        assert_eq!(extract_edges(&[0, 7, 0, 1, 255, 0]), vec![1, 3, 4]);
    }

    #[test]
    fn extract_edges_all_nonzero() {
        assert_eq!(extract_edges(&[1, 2, 3]), vec![0, 1, 2]);
    }

    #[test]
    fn write_cov_json_roundtrips_via_text() {
        let dir = std::env::temp_dir().join("cov_dump_test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.cov.json");
        write_cov_json(&path, &[1, 2, 3], &[2, 9], 65536).unwrap();
        let got = std::fs::read_to_string(&path).unwrap();
        assert_eq!(got, "{\"v1\":[1,2,3],\"v2\":[2,9],\"map_size\":65536}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn write_cov_json_empty_edges() {
        let dir = std::env::temp_dir().join("cov_dump_test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("empty.cov.json");
        write_cov_json(&path, &[], &[], 262144).unwrap();
        let got = std::fs::read_to_string(&path).unwrap();
        assert_eq!(got, "{\"v1\":[],\"v2\":[],\"map_size\":262144}");
        let _ = std::fs::remove_file(&path);
    }
}
