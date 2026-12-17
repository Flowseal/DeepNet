use crate::{Packet, PcapNgWriter};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{io::Write, ops::Index, sync::Arc};

// Keep a frozen view cheap even while late dissection updates modify the live tail.
// Only the touched block is copied, never the entire capture.
const BLOCK: usize = 256;

#[derive(Clone, Debug, Default)]
pub struct PacketBuffer {
    blocks: Vec<Arc<Vec<Packet>>>,
    len: usize,
    unordered: bool,
}

struct SharedPacket(Arc<Vec<Packet>>, usize);
impl std::ops::Deref for SharedPacket {
    type Target = Packet;
    fn deref(&self) -> &Packet {
        &self.0[self.1]
    }
}

impl PacketBuffer {
    pub fn shared(&self, id: u64) -> Option<impl std::ops::Deref<Target = Packet> + use<>> {
        let index = self.position(id)?;
        Some(SharedPacket(
            self.blocks[index / BLOCK].clone(),
            index % BLOCK,
        ))
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, index: usize) -> Option<&Packet> {
        self.blocks.get(index / BLOCK)?.get(index % BLOCK)
    }

    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut Packet> {
        Arc::make_mut(self.blocks.get_mut(index / BLOCK)?).get_mut(index % BLOCK)
    }

    pub fn first(&self) -> Option<&Packet> {
        self.get(0)
    }

    pub fn last(&self) -> Option<&Packet> {
        self.blocks.last()?.last()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Packet> {
        self.blocks.iter().flat_map(|b| b.iter())
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Packet> {
        self.blocks
            .iter_mut()
            .flat_map(|b| Arc::make_mut(b).iter_mut())
    }

    pub(crate) fn extend(&mut self, packets: Vec<Packet>) {
        self.unordered |= self
            .last()
            .zip(packets.first())
            .is_some_and(|(a, b)| a.id >= b.id)
            || packets.windows(2).any(|p| p[0].id >= p[1].id);
        let mut incoming = packets.into_iter();
        while incoming.len() > 0 {
            if self.len.is_multiple_of(BLOCK) {
                self.blocks.push(Arc::new(Vec::with_capacity(BLOCK)));
            }
            let block = Arc::make_mut(self.blocks.last_mut().unwrap());
            let n = incoming.len().min(BLOCK - block.len());
            block.extend(incoming.by_ref().take(n));
            self.len += n;
        }
    }

    pub fn write_from<W: Write>(
        &self,
        writer: &mut PcapNgWriter<W>,
        start: usize,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(start <= self.len, "Packet offset outside capture");
        for (i, block) in self.blocks.iter().enumerate().skip(start / BLOCK) {
            writer.write_packets(&block[start.saturating_sub(i * BLOCK)..])?;
        }
        Ok(())
    }

    pub fn write_pcapng(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let file = std::io::BufWriter::new(std::fs::File::create(path)?);
        self.write_from(&mut PcapNgWriter::new(file)?, 0)
    }

    // Frame numbers are normally dense and one-based. Saved subsets may have gaps.
    pub fn position(&self, id: u64) -> Option<usize> {
        let offset = usize::try_from(id.saturating_sub(1)).ok()?;
        if self.get(offset).is_some_and(|p| p.id == id) {
            return Some(offset);
        }
        let mut lo = 0;
        let mut hi = self.len;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self[mid].id.cmp(&id) {
                std::cmp::Ordering::Equal => return Some(mid),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        // Also support sessions built programmatically with out-of-order IDs.
        if self.unordered {
            self.iter().position(|p| p.id == id)
        } else {
            None
        }
    }
}

impl Index<usize> for PacketBuffer {
    type Output = Packet;
    fn index(&self, index: usize) -> &Packet {
        &self.blocks[index / BLOCK][index % BLOCK]
    }
}

// Keep the original flat sequence on disk.
impl Serialize for PacketBuffer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}
impl<'de> Deserialize<'de> for PacketBuffer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut buffer = Self::default();
        buffer.extend(Vec::deserialize(deserializer)?);
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packets(range: std::ops::Range<u64>) -> Vec<Packet> {
        range
            .map(|id| Packet::from_bytes(id * 2, id as f64, 0, 101, vec![0; 40]))
            .collect()
    }

    #[test]
    fn snapshots_share_unmodified_blocks_and_freeze_the_tail() {
        let mut live = PacketBuffer::default();
        live.extend(packets(1..601));
        let frozen = live.clone();
        let selected = live.shared(2).unwrap();
        live.extend(packets(601..811));
        live.get_mut(0).unwrap().info = "updated".into();
        assert_eq!(live.len(), 810);
        assert_eq!(frozen.len(), 600);
        assert!(Arc::ptr_eq(&live.blocks[1], &frozen.blocks[1]));
        assert_ne!(selected.info, live[0].info);
        assert_eq!(selected.info, frozen[0].info);
        assert_eq!(frozen.position(1200), Some(599));
        assert_eq!(frozen.position(1201), None);
        let json = serde_json::to_value(&frozen).unwrap();
        assert_eq!(json.as_array().unwrap().len(), 600);
        let restored: PacketBuffer = serde_json::from_value(json).unwrap();
        assert_eq!(restored[256].id, 514);
    }

    #[test]
    fn writing_a_growing_buffer_resumes_inside_a_block_without_duplicate_frames() {
        let mut live = PacketBuffer::default();
        let mut bytes = vec![];
        let mut writer = PcapNgWriter::new(&mut bytes).unwrap();
        for range in [1..14, 14..257, 257..501, 501..769] {
            let old = live.len();
            live.extend(packets(range));
            live.write_from(&mut writer, old).unwrap();
        }
        live.write_from(&mut writer, live.len()).unwrap();
        drop(writer);
        let parsed = crate::read_capture_bytes(&bytes).unwrap();
        assert_eq!(parsed.len(), 768);
        assert!(
            parsed
                .iter()
                .enumerate()
                .all(|(i, p)| (p.timestamp - (i + 1) as f64).abs() < 0.000001)
        );
    }
}
