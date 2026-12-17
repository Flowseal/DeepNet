//! Read-only interface counters. Monitoring does not open a packet capture handle.
use anyhow::Result;

#[derive(Clone, Debug)]
pub struct AdapterCounters {
    pub capture_id: String,
    pub name: String,
    pub description: String,
    pub connected: bool,
    pub received: u64,
    pub transmitted: u64,
}

#[cfg(windows)]
pub fn adapter_counters() -> Result<Vec<AdapterCounters>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2};
    let mut table = std::ptr::null_mut();
    // The Windows API owns an aligned MIB_IF_TABLE2 array and its allocation.
    unsafe {
        let code = GetIfTable2(&mut table);
        anyhow::ensure!(
            code == 0,
            "Cannot read interface counters: Windows error {code}"
        );
        anyhow::ensure!(
            !table.is_null(),
            "Windows returned an empty interface table"
        );
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let text = |s: &[u16]| {
            String::from_utf16_lossy(&s[..s.iter().position(|c| *c == 0).unwrap_or(s.len())])
        };
        let result=rows.iter().map(|r|{
            let g=r.InterfaceGuid;let d=g.data4;
            let capture_id=if r.Type==24 {"\\Device\\NPF_Loopback".into()} else {format!("\\Device\\NPF_{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",g.data1,g.data2,g.data3,d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7])};
            AdapterCounters{capture_id,name:text(&r.Alias),description:text(&r.Description),connected:r.OperStatus==1,received:r.InOctets,transmitted:r.OutOctets}
        }).collect();
        FreeMibTable(table as *const _);
        Ok(result)
    }
}

#[cfg(not(windows))]
pub fn adapter_counters() -> Result<Vec<AdapterCounters>> {
    Ok(Vec::new())
}
