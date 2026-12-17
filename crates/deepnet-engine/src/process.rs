use deepnet_core::{Packet, ProcessInfo};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(windows)]
mod etw;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SocketKey {
    tcp: bool,
    local_ip: IpAddr,
    local_port: u16,
    remote: Option<(IpAddr, u16)>,
}
#[derive(Clone)]
struct Ownership {
    key: SocketKey,
    process: ProcessInfo,
    first: f64,
    last: f64,
}

#[derive(Clone, Default)]
pub struct ProcessSnapshot {
    records: HashMap<(bool, u16), Vec<Ownership>>,
}
impl ProcessSnapshot {
    pub fn annotate(&self, packets: &mut [Packet]) {
        for packet in packets.iter_mut().filter(|p| p.process.is_none()) {
            let (Some(src), Some(dst), Some(sp), Some(dp)) =
                (packet.src, packet.dst, packet.src_port, packet.dst_port)
            else {
                continue;
            };
            let tcp = packet.transport.seq.is_some();
            for (local_ip, local_port, remote_ip, remote_port) in
                [(src, sp, dst, dp), (dst, dp, src, sp)]
            {
                let Some(records) = self.records.get(&(tcp, local_port)) else {
                    continue;
                };
                let candidates = records.iter().filter(|r| {
                    packet.timestamp >= r.first - 0.25
                        && packet.timestamp <= r.last + 0.25
                        && (r.key.local_ip == local_ip || r.key.local_ip.is_unspecified())
                        && r.key
                            .remote
                            .is_none_or(|remote| remote == (remote_ip, remote_port))
                });
                // Exact ETW UDP endpoint observations outrank ambiguous wildcard table rows.
                let precise = candidates.clone().any(|r| r.key.remote.is_some());
                let mut candidates = candidates.filter(|r| !precise || r.key.remote.is_some());
                if let Some(first) = candidates.next() {
                    if candidates.all(|c| {
                        c.process.pid == first.process.pid
                            && c.process.started_at == first.process.started_at
                    }) {
                        packet.process = Some(first.process.clone());
                    }
                    // Loopback can have two owners. The sending endpoint is preferred, never arbitrarily select one of several sockets at that endpoint.
                    break;
                }
            }
        }
    }
}

/// Temporal socket table observations. Ambiguous owners are intentionally left unresolved.
pub struct ProcessTracker {
    stop: Arc<AtomicBool>,
    history: Arc<Mutex<ProcessSnapshot>>,
    worker: Option<thread::JoinHandle<()>>,
    #[cfg(windows)]
    etw: Option<etw::EtwTracker>,
    pub status: String,
}
impl ProcessTracker {
    pub fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let history = Arc::new(Mutex::new(ProcessSnapshot::default()));
        let s = stop.clone();
        let h = history.clone();
        let worker = thread::spawn(move || {
            let mut active = HashMap::<(SocketKey, u32, u64), usize>::new();
            while !s.load(Ordering::Relaxed) {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs_f64();
                let sockets = snapshot();
                if let Ok(mut history) = h.lock() {
                    for (key, process) in sockets {
                        let history = history
                            .records
                            .entry((key.tcp, key.local_port))
                            .or_default();
                        let identity = (key.clone(), process.pid, process.started_at);
                        if let Some(index) = active
                            .get(&identity)
                            .copied()
                            .filter(|index| now - history[*index].last < 0.7)
                        {
                            history[index].last = now;
                        } else {
                            active.insert(identity, history.len());
                            history.push(Ownership {
                                key,
                                process,
                                first: now,
                                last: now,
                            });
                        }
                    }
                }
                thread::sleep(Duration::from_millis(200));
            }
        });
        #[cfg(windows)]
        let (etw, status) = match etw::EtwTracker::start(history.clone()) {
            Ok(e) => (Some(e), "ETW and IP Helper".into()),
            Err(e) => (None, format!("IP Helper only: ETW {e}")),
        };
        #[cfg(not(windows))]
        let status = "Process attribution is available on Windows".into();
        Self {
            stop,
            history,
            worker: Some(worker),
            #[cfg(windows)]
            etw,
            status,
        }
    }
    pub fn annotate(&self, packets: &mut [Packet]) {
        // A short read of the maintained port buckets replaces a deep copy of
        // every socket observed since capture start on each incoming batch.
        for batch in packets.chunks_mut(256) {
            if let Ok(history) = self.history.lock() {
                history.annotate(batch);
            }
        }
    }
    pub fn snapshot(&self) -> ProcessSnapshot {
        self.history
            .lock()
            .map(|snapshot| snapshot.clone())
            .unwrap_or_default()
    }
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        #[cfg(windows)]
        {
            self.etw.take();
        }
    }
}
impl Drop for ProcessTracker {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(not(windows))]
fn snapshot() -> Vec<(SocketKey, ProcessInfo)> {
    Vec::new()
}

#[cfg(windows)]
fn snapshot() -> Vec<(SocketKey, ProcessInfo)> {
    use std::{
        collections::HashMap,
        ffi::c_void,
        net::{Ipv4Addr, Ipv6Addr},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::*,
    };
    unsafe fn table(tcp: bool, family: u32) -> Option<Vec<u64>> {
        let mut size = 0u32;
        let result = unsafe {
            if tcp {
                GetExtendedTcpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            } else {
                GetExtendedUdpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            }
        };
        if result != 122 && result != 0 {
            return None;
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8) + 1];
        let result = unsafe {
            if tcp {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            } else {
                GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            }
        };
        (result == 0).then_some(buf)
    }
    fn port(p: u32) -> u16 {
        u16::from_be(p as u16)
    }
    fn info(pid: u32) -> ProcessInfo {
        let mut path = String::new();
        let mut started_at = 0;
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !handle.is_null() {
                let mut buf = vec![0u16; 32768];
                let mut size = buf.len() as u32;
                if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 {
                    path = String::from_utf16_lossy(&buf[..size as usize]);
                }
                let mut created = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                let mut exit = created;
                let mut kernel = created;
                let mut user = created;
                if GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) != 0 {
                    started_at =
                        ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
                }
                CloseHandle(handle);
            }
        }
        let name = std::path::Path::new(&path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("PID {pid}"));
        ProcessInfo {
            pid,
            name,
            path,
            started_at,
        }
    }
    let mut result = Vec::new();
    let mut processes = HashMap::<u32, ProcessInfo>::new();
    let mut add = |key, pid| {
        if pid != 0 {
            let p = processes.entry(pid).or_insert_with(|| info(pid));
            result.push((key, p.clone()));
        }
    };
    unsafe {
        if let Some(t) = table(true, AF_INET as u32) {
            let t = &*(t.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                add(
                    SocketKey {
                        tcp: true,
                        local_ip: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).into(),
                        local_port: port(r.dwLocalPort),
                        remote: Some((
                            Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).into(),
                            port(r.dwRemotePort),
                        )),
                    },
                    r.dwOwningPid,
                );
            }
        }
        if let Some(t) = table(true, AF_INET6 as u32) {
            let t = &*(t.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                add(
                    SocketKey {
                        tcp: true,
                        local_ip: Ipv6Addr::from(r.ucLocalAddr).into(),
                        local_port: port(r.dwLocalPort),
                        remote: Some((Ipv6Addr::from(r.ucRemoteAddr).into(), port(r.dwRemotePort))),
                    },
                    r.dwOwningPid,
                );
            }
        }
        if let Some(t) = table(false, AF_INET as u32) {
            let t = &*(t.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                add(
                    SocketKey {
                        tcp: false,
                        local_ip: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).into(),
                        local_port: port(r.dwLocalPort),
                        remote: None,
                    },
                    r.dwOwningPid,
                );
            }
        }
        if let Some(t) = table(false, AF_INET6 as u32) {
            let t = &*(t.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
            for r in rows {
                add(
                    SocketKey {
                        tcp: false,
                        local_ip: Ipv6Addr::from(r.ucLocalAddr).into(),
                        local_port: port(r.dwLocalPort),
                        remote: None,
                    },
                    r.dwOwningPid,
                );
            }
        }
    }
    result
}
