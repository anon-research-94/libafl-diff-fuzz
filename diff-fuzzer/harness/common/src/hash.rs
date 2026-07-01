/// djb2 hash — mirrors the C implementation used in all five existing wrappers.
pub fn djb2(data: &[u8]) -> u64 {
    let mut h: u64 = 5381;
    for &b in data {
        h = h.wrapping_mul(33).wrapping_add(b as u64);
    }
    h
}

/// Fold a second hash into an accumulator using the same XOR-mix pattern as
/// the C wrappers: `h = h * 33 ^ djb2(slice)`.
pub fn fold(acc: u64, data: &[u8]) -> u64 {
    acc.wrapping_mul(33) ^ djb2(data)
}

/// Hash the divergence condition tag, then fold in the full file content.
pub fn full_content_hash(tag: &str, content: &[u8]) -> u64 {
    let h = djb2(tag.as_bytes());
    fold(h, content)
}

/// Hash the divergence condition tag, then fold in only the specified byte
/// regions from the input.  Regions are (offset, length) pairs.  Regions
/// that extend past the end of the input are silently truncated.
pub fn region_hash(tag: &str, content: &[u8], regions: &[(usize, usize)]) -> u64 {
    let mut h = djb2(tag.as_bytes());
    for &(offset, length) in regions {
        if offset >= content.len() {
            continue;
        }
        let end = (offset + length).min(content.len());
        h = fold(h, &content[offset..end]);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn djb2_known_value() {
        // "hello" → djb2 (u64) = 210714636441
        assert_eq!(djb2(b"hello"), 210714636441);
    }

    #[test]
    fn djb2_empty_returns_seed() {
        // Empty input should return the initial seed value.
        assert_eq!(djb2(b""), 5381);
    }

    #[test]
    fn djb2_deterministic() {
        // Same input must always produce the same hash (dedup contract).
        let a = djb2(b"test input bytes");
        let b = djb2(b"test input bytes");
        assert_eq!(a, b);
    }

    #[test]
    fn full_content_hash_tag_isolation() {
        // Different tags with identical content must produce different hashes.
        // This is critical: without it, a cond3 divergence could suppress a
        // cond4 divergence on the same input.
        let content = b"some fuzzer input";
        let h1 = full_content_hash("cond3_exit_code", content);
        let h2 = full_content_hash("cond4_output", content);
        assert_ne!(h1, h2);
    }

    #[test]
    fn full_content_and_region_differ_for_same_input() {
        let content = b"abcdefghij";
        let tag = "cond3";
        let full = full_content_hash(tag, content);
        let region = region_hash(tag, content, &[(0, 3)]);
        assert_ne!(full, region);
    }

    #[test]
    fn region_hash_reads_correct_bytes() {
        // Hashing bytes [3..6] should differ from hashing bytes [0..3].
        let content = b"AAAbbbCCC";
        let tag = "rule";
        let h_start = region_hash(tag, content, &[(0, 3)]); // "AAA"
        let h_mid   = region_hash(tag, content, &[(3, 3)]); // "bbb"
        assert_ne!(h_start, h_mid);

        // Hashing bytes [3..6] should match hashing "bbb" directly.
        let h_direct = region_hash(tag, b"bbb", &[(0, 3)]);
        assert_eq!(h_mid, h_direct);
    }

    #[test]
    fn region_hash_truncates_gracefully() {
        let content = b"abc";
        // Region extends past end — should not panic, and should hash
        // the truncated slice [2..3] ("c"), not [2..12].
        let h_truncated = region_hash("tag", content, &[(2, 10)]);
        let h_exact     = region_hash("tag", content, &[(2, 1)]);
        assert_eq!(h_truncated, h_exact);
    }

    #[test]
    fn region_hash_skips_out_of_bounds_region() {
        // A region starting past the end of input is silently skipped.
        // Result should equal just hashing the tag with no regions.
        let content = b"abc";
        let h = region_hash("tag", content, &[(100, 5)]);
        let h_tag_only = djb2(b"tag");
        assert_eq!(h, h_tag_only);
    }

    #[test]
    fn fold_is_order_dependent() {
        let base = djb2(b"seed");
        let ab = fold(fold(base, b"aaa"), b"bbb");
        let ba = fold(fold(base, b"bbb"), b"aaa");
        assert_ne!(ab, ba);
    }
}
