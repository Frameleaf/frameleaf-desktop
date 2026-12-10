use std::io::{self, Read};

use serde::{Deserialize, Serialize};

use crate::keys::derive;
use crate::{invalid, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkerParams {
    pub min: usize,
    /// A power of two.
    pub avg: usize,
    pub max: usize,
}

pub const DEFAULT_CHUNKER: ChunkerParams = ChunkerParams {
    min: 512 * 1024,
    avg: 2 * 1024 * 1024,
    max: 8 * 1024 * 1024,
};

pub fn check_chunker(params: &ChunkerParams) -> Result<()> {
    let ChunkerParams { min, avg, max } = *params;
    let bits = avg.trailing_zeros();
    let fine = avg.is_power_of_two()
        && (8..=26).contains(&bits)
        && min >= 64
        && min < avg
        && avg < max
        && max <= 64 << 20;
    if !fine {
        return Err(invalid(
            "Chunk sizes must satisfy 64 <= min < avg < max <= 64 MiB, with avg a power of two",
        ));
    }
    Ok(())
}

/// 256 values from the repository's cut key: without the key, nobody can predict where files are cut.
pub fn gear_table(cut_key: &[u8]) -> [u32; 256] {
    let bytes = derive(cut_key, &[], "gear", 1024);
    std::array::from_fn(|index| {
        u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
    })
}

const fn top_bits(count: u32) -> u32 {
    u32::MAX << (32 - count)
}

/// FastCDC with normalised chunking: a stricter test before the average size and a looser one after it,
/// which keeps sizes close to the average. Returns how many bytes of `data` form the next chunk, or None
/// when more data is needed to decide.
pub fn cut_point(
    data: &[u8],
    last: bool,
    params: &ChunkerParams,
    gear: &[u32; 256],
) -> Option<usize> {
    let ChunkerParams { min, avg, max } = *params;
    if data.len() <= min {
        return last.then_some(data.len());
    }
    let bits = avg.trailing_zeros();
    let (strict, loose) = (top_bits(bits + 2), top_bits(bits - 2));
    let end = data.len().min(max);
    let mid = end.min(avg);
    let mut hash = 0u32;
    if min < mid {
        for (offset, &byte) in data[min..mid].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            if hash & strict == 0 {
                return Some(min + offset + 1);
            }
        }
    }
    let loose_start = min.max(mid);
    if loose_start < end {
        for (offset, &byte) in data[loose_start..end].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            if hash & loose == 0 {
                return Some(loose_start + offset + 1);
            }
        }
    }
    (end == max || last).then_some(end)
}

/// Cuts a stream into chunks. The same bytes under the same key always give the same chunks, however
/// the reader hands them over. A read error is the source's, and ends the iteration.
pub fn chunks<'a, R: Read + 'a>(
    reader: R,
    params: ChunkerParams,
    gear: &'a [u32; 256],
) -> impl Iterator<Item = io::Result<Vec<u8>>> + 'a {
    let mut reader = reader;
    let max_buf = params.max.saturating_add(params.max.min(8 * 1024 * 1024));
    let mut buf: Vec<u8> = Vec::new();
    let mut pos: usize = 0;
    let mut len: usize = 0;
    let mut ended = false;
    std::iter::from_fn(move || loop {
        // Deciding a cut never needs more than `max` bytes, so wait until that much is in hand.
        while !ended && len - pos < params.max {
            if len == buf.len() {
                let avail = len - pos;
                if avail == 0 {
                    pos = 0;
                    len = 0;
                } else if buf.len() >= max_buf {
                    buf.copy_within(pos..len, 0);
                    pos = 0;
                    len = avail;
                }
                if len == buf.len() {
                    let initial = (64 * 1024).min(max_buf).max(1);
                    let next_len = if buf.is_empty() {
                        initial
                    } else {
                        buf.len().saturating_mul(2).min(max_buf)
                    };
                    buf.resize(next_len, 0);
                }
            }
            match reader.read(&mut buf[len..]) {
                Ok(0) => ended = true,
                Ok(read) => len += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    pos = 0;
                    len = 0;
                    ended = true;
                    return Some(Err(error));
                }
            }
        }
        if pos == len {
            return None;
        }
        if let Some(cut) = cut_point(&buf[pos..len], ended, &params, gear) {
            let chunk = buf[pos..pos + cut].to_vec();
            pos += cut;
            if pos == len {
                pos = 0;
                len = 0;
            }
            return Some(Ok(chunk));
        }
    })
}
