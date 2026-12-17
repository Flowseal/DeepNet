//! Kernel-Network ETW events supply process IDs for sockets missed between table polls.
//! Session setup can require elevation. Failure leaves the IP Helper path operational.
use super::{Ownership, ProcessSnapshot, SocketKey};
use anyhow::{Result, bail};
use deepnet_core::ProcessInfo;
use std::{
    collections::HashMap,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    thread,
};
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::{Diagnostics::Etw::*, Threading::*},
    },
    core::GUID,
};

const PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
struct Context {
    history: Arc<Mutex<ProcessSnapshot>>,
    active: Mutex<HashMap<(SocketKey, u32), usize>>,
}
pub(super) struct EtwTracker {
    session: CONTROLTRACE_HANDLE,
    trace: PROCESSTRACE_HANDLE,
    worker: Option<thread::JoinHandle<()>>,
    properties: Vec<u64>,
    context: Box<Context>,
}

impl EtwTracker {
    pub fn start(history: Arc<Mutex<ProcessSnapshot>>) -> Result<Self> {
        let name: Vec<u16> = format!(
            "DeepNet-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        )
        .encode_utf16()
        .chain(Some(0))
        .collect();
        let size = size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2;
        let mut properties = vec![0u64; size.div_ceil(8)];
        let ptr = properties.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        let mut session = CONTROLTRACE_HANDLE::default();
        unsafe {
            (*ptr).Wnode.BufferSize = size as u32;
            (*ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*ptr).Wnode.ClientContext = 2;
            (*ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*ptr).FlushTimer = 1;
            (*ptr).BufferSize = 64;
            (*ptr).MinimumBuffers = 2;
            (*ptr).MaximumBuffers = 16;
            (*ptr).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                (ptr as *mut u8).add(size_of::<EVENT_TRACE_PROPERTIES>()) as *mut u16,
                name.len(),
            );
            let status = StartTraceW(&mut session, name.as_ptr(), ptr);
            if status != 0 {
                bail!("StartTrace error {status}");
            }
            let status = EnableTraceEx2(
                session,
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                5,
                u64::MAX,
                0,
                0,
                std::ptr::null(),
            );
            if status != 0 {
                ControlTraceW(session, std::ptr::null(), ptr, EVENT_TRACE_CONTROL_STOP);
                bail!("EnableTrace error {status}");
            }
            let mut context = Box::new(Context {
                history,
                active: Mutex::new(HashMap::new()),
            });
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: name.as_ptr() as *mut u16,
                ..Default::default()
            };
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(event);
            logfile.Context = &mut *context as *mut Context as *mut _;
            let trace = OpenTraceW(&mut logfile);
            if trace.Value == u64::MAX {
                ControlTraceW(session, std::ptr::null(), ptr, EVENT_TRACE_CONTROL_STOP);
                bail!("OpenTrace failed");
            }
            let worker = thread::spawn(move || {
                ProcessTrace(&trace, 1, std::ptr::null(), std::ptr::null());
            });
            Ok(Self {
                session,
                trace,
                worker: Some(worker),
                properties,
                context,
            })
        }
    }
}
impl Drop for EtwTracker {
    fn drop(&mut self) {
        unsafe {
            ControlTraceW(
                self.session,
                std::ptr::null(),
                self.properties.as_mut_ptr() as *mut _,
                EVENT_TRACE_CONTROL_STOP,
            );
            CloseTrace(self.trace);
        }
        if let Some(t) = self.worker.take() {
            let _ = t.join();
        }
        let _ = &self.context;
    }
}

unsafe fn property(record: *const EVENT_RECORD, name: &str) -> Option<Vec<u8>> {
    let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0;
    if unsafe { TdhGetPropertySize(record, 0, std::ptr::null(), 1, &descriptor, &mut size) } != 0
        || size > 1024
    {
        return None;
    }
    let mut bytes = vec![0; size as usize];
    if unsafe {
        TdhGetProperty(
            record,
            0,
            std::ptr::null(),
            1,
            &descriptor,
            size,
            bytes.as_mut_ptr(),
        )
    } != 0
    {
        return None;
    }
    Some(bytes)
}
unsafe extern "system" fn event(record: *mut EVENT_RECORD) {
    // Never unwind across an ETW callback.
    let _ = std::panic::catch_unwind(|| unsafe { on_event(record) });
}
unsafe fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() || unsafe { (*record).UserContext.is_null() } {
        return;
    }
    let id = unsafe { (*record).EventHeader.EventDescriptor.Id };
    let tcp = matches!(id,10..=18|26..=34);
    let udp = matches!(id, 42 | 43 | 58 | 59);
    if !tcp && !udp {
        return;
    }
    let pid = unsafe { property(record, "PID") }.and_then(|b| {
        b.get(..4)
            .map(|p| u32::from_le_bytes(p.try_into().unwrap()))
    });
    let Some(pid) = pid.filter(|p| *p > 0) else {
        return;
    };
    fn address(bytes: Vec<u8>) -> Option<IpAddr> {
        match bytes.len() {
            4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
            16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
            _ => None,
        }
    }
    let source = unsafe { property(record, "saddr") }.and_then(address);
    let destination = unsafe { property(record, "daddr") }.and_then(address);
    let sport = unsafe { property(record, "sport") }.and_then(|b| {
        b.get(..2)
            .map(|p| u16::from_be_bytes(p.try_into().unwrap()))
    });
    let dport = unsafe { property(record, "dport") }.and_then(|b| {
        b.get(..2)
            .map(|p| u16::from_be_bytes(p.try_into().unwrap()))
    });
    let (Some(source), Some(destination), Some(sport), Some(dport)) =
        (source, destination, sport, dport)
    else {
        return;
    };
    // EVENT_RECORD timestamps are normalized to FILETIME by ProcessTrace unless RAW_TIMESTAMP is requested.
    let timestamp =
        unsafe { (*record).EventHeader.TimeStamp } as f64 / 10_000_000.0 - 11_644_473_600.0;
    let context = unsafe { &*((*record).UserContext as *const Context) };
    let receive = matches!(id, 11 | 15 | 27 | 31 | 43 | 59);
    let key = if receive {
        SocketKey {
            tcp,
            local_ip: destination,
            local_port: dport,
            remote: Some((source, sport)),
        }
    } else {
        SocketKey {
            tcp,
            local_ip: source,
            local_port: sport,
            remote: Some((destination, dport)),
        }
    };
    if let Ok(mut history) = context.history.lock() {
        let Ok(mut active) = context.active.lock() else {
            return;
        };
        let history = history
            .records
            .entry((key.tcp, key.local_port))
            .or_default();
        let identity = (key.clone(), pid);
        if let Some(index) = active
            .get(&identity)
            .copied()
            .filter(|index| timestamp - history[*index].last < 2.0)
        {
            history[index].last = timestamp.max(history[index].last);
            return;
        }
        active.insert(identity, history.len());
        history.push(Ownership {
            key,
            process: metadata(pid),
            first: timestamp,
            last: timestamp,
        });
    }
}
fn metadata(pid: u32) -> ProcessInfo {
    let mut path = String::new();
    let mut started_at = 0;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !handle.is_null() {
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 {
                path = String::from_utf16_lossy(&buf[..len as usize]);
            }
            let mut a = FILETIME {
                dwHighDateTime: 0,
                dwLowDateTime: 0,
            };
            let (mut b, mut c, mut d) = (a, a, a);
            if GetProcessTimes(handle, &mut a, &mut b, &mut c, &mut d) != 0 {
                started_at = (a.dwHighDateTime as u64) << 32 | a.dwLowDateTime as u64;
            }
            CloseHandle(handle);
        }
    }
    let name = std::path::Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("PID {pid}"));
    ProcessInfo {
        pid,
        name,
        path,
        started_at,
    }
}
