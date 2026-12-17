use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaptureStats {
    /// dumpcap sync P messages are incremental counts, summed here.
    pub packets_reported: u64,
    pub drops: Vec<InterfaceDrops>,
    pub current_file: Option<PathBuf>,
    pub messages: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterfaceDrops {
    pub interface: String,
    pub dropped: u64,
}

/// Decode the private dumpcap parent protocol (indicator plus 24-bit big-endian size).
/// A live log may end in an incomplete block. No partial message is interpreted.
pub(crate) fn parse_sync_log(bytes: &[u8]) -> CaptureStats {
    parse_messages(bytes, 0)
}
fn parse_messages(bytes: &[u8], depth: u8) -> CaptureStats {
    let mut stats = CaptureStats::default();
    let mut offset = 0;
    while let Some(header) = bytes.get(offset..offset + 4) {
        let length =
            ((header[1] as usize) << 16) | ((header[2] as usize) << 8) | header[3] as usize;
        if length > 512_000 {
            break;
        }
        let Some(payload) = bytes.get(offset + 4..offset + 4 + length) else {
            break;
        };
        let text = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        match header[0] {
            b'P' => {
                stats.packets_reported = stats
                    .packets_reported
                    .saturating_add(text.parse::<u64>().unwrap_or(0));
            }
            b'D' => {
                if let Some((count, interface)) = text.split_once(':')
                    && let Ok(dropped) = count.parse()
                {
                    stats.drops.push(InterfaceDrops {
                        interface: interface.into(),
                        dropped,
                    });
                }
            }
            b'F' => stats.current_file = Some(text.into()),
            b'E' | b'W' => {
                let nested = if depth < 8 {
                    parse_messages(payload, depth + 1)
                } else {
                    CaptureStats::default()
                };
                if nested.messages.is_empty() {
                    if !text.is_empty() {
                        stats.messages.push(text);
                    }
                } else {
                    stats.messages.extend(nested.messages);
                }
            }
            b'L' | b'B' | b'X' if !text.is_empty() => {
                stats.messages.push(text);
            }
            _ => {}
        }
        offset += 4 + length;
    }
    stats
}

#[cfg(windows)]
pub(crate) struct SignalPipe {
    pub id: String,
    file: std::fs::File,
}
#[cfg(windows)]
impl SignalPipe {
    pub fn create() -> anyhow::Result<Self> {
        use anyhow::{Context, ensure};
        use std::{mem::size_of, os::windows::io::FromRawHandle};
        use windows_sys::Win32::{
            Foundation::{INVALID_HANDLE_VALUE, LocalFree},
            Security::{
                Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SECURITY_ATTRIBUTES,
            },
            Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_OUTBOUND},
            System::Pipes::*,
        };
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)
            .map_err(|e| anyhow::anyhow!("Cannot create capture control id: {e}"))?;
        let id = format!(
            "deepnet-{}-{}",
            std::process::id(),
            random
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
        );
        let name: Vec<u16> = format!(r"\\.\pipe\wireshark.{id}.signal")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // Protected ACL: only the object's owner and LocalSystem. OW is the Windows Owner Rights SID.
        let acl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;OW)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = std::ptr::null_mut();
        unsafe {
            ensure!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    acl.as_ptr(),
                    1,
                    &mut descriptor,
                    std::ptr::null_mut()
                ) != 0,
                "Cannot set capture control ACL: {}",
                std::io::Error::last_os_error()
            );
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let handle = CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64,
                0,
                0,
                &attributes,
            );
            LocalFree(descriptor);
            ensure!(
                handle != INVALID_HANDLE_VALUE,
                "Cannot create capture control pipe: {}",
                std::io::Error::last_os_error()
            );
            let file = std::fs::File::from_raw_handle(handle);
            Ok::<Self, anyhow::Error>(Self { id, file })
        }
        .context("Cannot create private dumpcap signal pipe")
    }
    pub fn request_stop(&mut self) -> anyhow::Result<()> {
        use std::io::Write;
        self.file.write_all(b"QUIT\0")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn message(kind: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut b = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        b.extend_from_slice(payload);
        b
    }
    #[test]
    fn counts_and_partial_tail() {
        let mut b = message(b'P', b"7\0");
        b.extend(message(b'P', b"3\0"));
        b.extend(message(b'D', b"2:Ethernet\0"));
        b.extend([b'P', 0, 0, 5, b'1']);
        let s = parse_sync_log(&b);
        assert_eq!(s.packets_reported, 10);
        assert_eq!(s.drops[0].dropped, 2);
    }
    #[test]
    fn nested_errors() {
        let mut e = message(b'E', b"No permission\0");
        e.extend(message(b'E', b"Install Npcap\0"));
        let s = parse_sync_log(&message(b'E', &e));
        assert!(s.messages.iter().any(|m| m.contains("No permission")));
    }
}
