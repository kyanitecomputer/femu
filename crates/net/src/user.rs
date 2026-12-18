//! A user-mode network for a NIC: the in-process DHCP server of [`PxeWire`], plus a TCP/IP stack
//! (smoltcp) that answers ARP and ping for the server address and forwards TCP connections from
//! host sockets to ports of the guest, like QEMU's `hostfwd`.
//!
//! The stack runs on the machine's clock, not the host's, so its retransmission timers keep
//! pace with a guest that runs much slower than real time. Host sockets are polled, at most once
//! every [`HOST_IO_EVERY`] polls of the wire, to keep the cost of system calls out of the
//! emulation loop.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

use femu_bus::Clock;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

use crate::pxe::{PxeConfig, PxeWire};
use crate::wire::WireBackend;

/// Wire polls between two looks at the host sockets.
const HOST_IO_EVERY: u32 = 32;
/// Host connections open at a time; further ones wait in the host's backlog.
const MAX_CONNECTIONS: usize = 64;
/// Bytes of buffer per direction of a forwarded connection.
const BUFFER: usize = 32 * 1024;
/// The shortest Ethernet frame, without the FCS.
const MIN_FRAME: usize = 60;
/// Ethernet frame size the stack uses, without the FCS.
const MTU: usize = 1514;

/// One forwarded port: host connections to `bind` go to `guest_port` of the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostForward {
    pub bind: SocketAddr,
    pub guest_port: u16,
}

/// The frames the stack and the guest exchange, as smoltcp's device.
#[derive(Default)]
struct FrameQueues {
    /// From the guest to the stack.
    to_stack: VecDeque<Vec<u8>>,
    /// From the stack to the guest.
    to_guest: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        self.0.push_back(frame);
        result
    }
}

impl Device for FrameQueues {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let frame = self.to_stack.pop_front()?;
        Some((Rx(frame), Tx(&mut self.to_guest)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.to_guest))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        caps
    }
}

/// One host connection and the stack socket that carries it to the guest.
struct Connection {
    stream: TcpStream,
    handle: SocketHandle,
    /// Bytes the guest sent that the host socket did not take yet.
    to_host: Vec<u8>,
    /// The guest accepted the connection at some point.
    established: bool,
    host_closed: bool,
    shut_host_write: bool,
}

/// The wire of a user-mode network, see the module documentation.
pub struct UserWire {
    dhcp: PxeWire,
    clock: Clock,
    frames: FrameQueues,
    iface: Interface,
    sockets: SocketSet<'static>,
    guest: Ipv4Addr,
    listeners: Vec<(TcpListener, u16)>,
    connections: Vec<Connection>,
    next_port: u16,
    polls: u32,
}

impl UserWire {
    /// Builds the wire with the addresses of `cfg` and listens for every forward. The listeners
    /// are non-blocking; binding fails if a port is taken.
    pub fn new(cfg: PxeConfig, clock: Clock, forwards: &[HostForward]) -> std::io::Result<Self> {
        let server_ip = Ipv4Address::from(cfg.server_ip);
        let guest = Ipv4Addr::from(cfg.client_ip);
        let prefix = cfg.netmask.iter().map(|b| b.count_ones()).sum::<u32>() as u8;
        let mut frames = FrameQueues::default();
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(cfg.server_mac)));
        config.random_seed = 0x6665_6d75;
        let mut iface = Interface::new(config, &mut frames, now(&clock));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(server_ip), prefix))
                .expect("one address fits");
        });
        let mut listeners = Vec::new();
        for f in forwards {
            let listener = TcpListener::bind(f.bind)?;
            listener.set_nonblocking(true)?;
            listeners.push((listener, f.guest_port));
        }
        Ok(Self {
            dhcp: PxeWire::new(cfg),
            clock,
            frames,
            iface,
            sockets: SocketSet::new(Vec::new()),
            guest,
            listeners,
            connections: Vec::new(),
            next_port: 49152,
            polls: 0,
        })
    }

    /// Forwarded connections that are open.
    pub fn open_connections(&self) -> usize {
        self.connections.len()
    }

    fn accept(&mut self) {
        for i in 0..self.listeners.len() {
            while self.connections.len() < MAX_CONNECTIONS {
                let (stream, _) = match self.listeners[i].0.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let guest_port = self.listeners[i].1;
                if stream.set_nonblocking(true).is_err() || stream.set_nodelay(true).is_err() {
                    continue;
                }
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; BUFFER]),
                    tcp::SocketBuffer::new(vec![0; BUFFER]),
                );
                socket.set_nagle_enabled(false);
                let port = self.next_port;
                self.next_port = if port == u16::MAX { 49152 } else { port + 1 };
                let remote = (IpAddress::Ipv4(self.guest), guest_port);
                if socket.connect(self.iface.context(), remote, port).is_err() {
                    continue;
                }
                let handle = self.sockets.add(socket);
                self.connections.push(Connection {
                    stream,
                    handle,
                    to_host: Vec::new(),
                    established: false,
                    host_closed: false,
                    shut_host_write: false,
                });
            }
        }
    }

    /// Moves bytes between the host sockets and the stack's sockets, and drops finished ones.
    fn pump(&mut self) {
        self.accept();
        let mut buf = [0u8; 8192];
        let mut i = 0;
        while i < self.connections.len() {
            let c = &mut self.connections[i];
            let sock = self.sockets.get_mut::<tcp::Socket>(c.handle);
            let mut broken = false;
            c.established |= sock.state() == tcp::State::Established;

            // Guest to host.
            while sock.can_recv() && c.to_host.len() < BUFFER {
                match sock.recv_slice(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => c.to_host.extend_from_slice(&buf[..n]),
                }
            }
            while !c.to_host.is_empty() {
                match c.stream.write(&c.to_host) {
                    Ok(0) => break,
                    Ok(n) => {
                        c.to_host.drain(..n);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        broken = true;
                        break;
                    }
                }
            }
            if c.established
                && !sock.may_recv()
                && !sock.can_recv()
                && c.to_host.is_empty()
                && !c.shut_host_write
            {
                c.shut_host_write = true;
                let _ = c.stream.shutdown(std::net::Shutdown::Write);
            }

            // Host to guest.
            while !c.host_closed && sock.may_send() && sock.can_send() {
                let room = sock.send_capacity() - sock.send_queue();
                if room == 0 {
                    break;
                }
                let want = room.min(buf.len());
                match c.stream.read(&mut buf[..want]) {
                    Ok(0) => {
                        c.host_closed = true;
                        sock.close();
                    }
                    Ok(n) => {
                        let _ = sock.send_slice(&buf[..n]);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        broken = true;
                        break;
                    }
                }
            }

            let done = sock.state() == tcp::State::Closed && c.to_host.is_empty();
            if broken {
                sock.abort();
            }
            if broken || done {
                let handle = c.handle;
                self.connections.swap_remove(i);
                self.sockets.remove(handle);
            } else {
                i += 1;
            }
        }
    }

    fn step(&mut self) {
        let _: PollResult = self
            .iface
            .poll(now(&self.clock), &mut self.frames, &mut self.sockets);
    }
}

/// The machine time, which smoltcp wants in microseconds.
fn now(clock: &Clock) -> Instant {
    Instant::from_micros((clock.now() / 1000) as i64)
}

/// Whether `FEMU_USERNET_TRACE` asks for a line per frame the stack and the guest exchange.
fn trace() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("FEMU_USERNET_TRACE").is_some())
}

/// One line about a frame, for the trace.
fn summary(f: &[u8]) -> String {
    if f.len() >= 54 && f[12..14] == [8, 0] && f[23] == 6 {
        return format!(
            "tcp {}:{} > {}:{} flags {:#04x} len {}",
            Ipv4Addr::new(f[26], f[27], f[28], f[29]),
            u16::from_be_bytes([f[34], f[35]]),
            Ipv4Addr::new(f[30], f[31], f[32], f[33]),
            u16::from_be_bytes([f[36], f[37]]),
            f[47],
            f.len()
        );
    }
    format!(
        "ethertype {:02x}{:02x} len {}",
        f.get(12).copied().unwrap_or(0),
        f.get(13).copied().unwrap_or(0),
        f.len()
    )
}

/// True for a frame that belongs to the DHCP or TFTP server of [`PxeWire`]: IPv4 UDP to
/// port 67 or 69.
fn is_dhcp(frame: &[u8]) -> bool {
    if frame.len() < 14 + 20 + 8 || frame[12..14] != [0x08, 0x00] || frame[23] != 17 {
        return false;
    }
    let ihl = usize::from(frame[14] & 0xf) * 4;
    let Some(udp) = frame.get(14 + ihl..14 + ihl + 4) else {
        return false;
    };
    matches!(u16::from_be_bytes([udp[2], udp[3]]), 67 | 69)
}

impl WireBackend for UserWire {
    fn link_up(&self) -> bool {
        true
    }

    fn on_tx(&mut self, frame: &[u8]) {
        if trace() {
            eprintln!("usernet: guest sent {}", summary(frame));
        }
        if is_dhcp(frame) {
            self.dhcp.on_tx(frame);
        } else {
            self.frames.to_stack.push_back(frame.to_vec());
        }
    }

    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        if let Some(frame) = self.dhcp.poll_rx() {
            return Some(frame);
        }
        self.polls = self.polls.wrapping_add(1);
        if self.polls.is_multiple_of(HOST_IO_EVERY) {
            self.pump();
        }
        self.step();
        let mut frame = self.frames.to_guest.pop_front();
        // A wire pads short frames, and the MAC of the guest drops runts.
        if let Some(f) = frame.as_mut() {
            f.resize(f.len().max(MIN_FRAME), 0);
        }
        if let Some(f) = &frame
            && trace()
        {
            eprintln!("usernet: guest gets {}", summary(f));
        }
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant as HostInstant};

    /// A guest: a smoltcp stack with the DHCP lease's address that echoes on a port.
    struct Guest {
        frames: FrameQueues,
        iface: Interface,
        sockets: SocketSet<'static>,
        handle: SocketHandle,
        clock: Clock,
    }

    impl Guest {
        fn new(clock: Clock, port: u16) -> Self {
            let mut frames = FrameQueues::default();
            let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress([
                2, 0, 0, 0, 0, 9,
            ])));
            config.random_seed = 7;
            let mut iface = Interface::new(config, &mut frames, now(&clock));
            iface.update_ip_addrs(|a| {
                a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 15), 24))
                    .unwrap();
            });
            let mut sockets = SocketSet::new(Vec::new());
            let mut s = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER]),
                tcp::SocketBuffer::new(vec![0; BUFFER]),
            );
            s.listen(port).unwrap();
            let handle = sockets.add(s);
            Self {
                frames,
                iface,
                sockets,
                handle,
                clock,
            }
        }

        /// Echoes what arrived, and closes when the peer did.
        fn step(&mut self) {
            let _: PollResult =
                self.iface
                    .poll(now(&self.clock), &mut self.frames, &mut self.sockets);
            let s = self.sockets.get_mut::<tcp::Socket>(self.handle);
            let mut buf = [0u8; 4096];
            while s.can_recv() && s.can_send() {
                let n = s.recv_slice(&mut buf).unwrap();
                s.send_slice(&buf[..n]).unwrap();
            }
            if !s.may_recv() && s.may_send() {
                s.close();
            }
            let _: PollResult =
                self.iface
                    .poll(now(&self.clock), &mut self.frames, &mut self.sockets);
        }
    }

    /// Runs the wire and the guest against each other until `done` or a time limit, moving the
    /// machine clock on 1 ms per round.
    fn run(
        wire: &mut UserWire,
        guest: &mut Guest,
        clock: &Clock,
        mut done: impl FnMut(&UserWire, &Guest) -> bool,
    ) {
        let limit = HostInstant::now() + Duration::from_secs(10);
        while !done(wire, guest) {
            assert!(
                HostInstant::now() < limit,
                "timed out: conns {} wire sockets {:?} guest {:?}",
                wire.connections.len(),
                wire.connections
                    .iter()
                    .map(|c| wire.sockets.get::<tcp::Socket>(c.handle).state())
                    .collect::<Vec<_>>(),
                guest.sockets.get::<tcp::Socket>(guest.handle).state()
            );
            clock.advance(1_000_000);
            while let Some(f) = wire.poll_rx() {
                guest.frames.to_stack.push_back(f);
            }
            guest.step();
            while let Some(f) = guest.frames.to_guest.pop_front() {
                wire.on_tx(&f);
            }
        }
    }

    fn user_wire(clock: &Clock, forwards: &[HostForward]) -> UserWire {
        UserWire::new(PxeConfig::new("", Vec::new()), clock.clone(), forwards).unwrap()
    }

    fn loopback_forward(guest_port: u16) -> HostForward {
        HostForward {
            bind: "127.0.0.1:0".parse().unwrap(),
            guest_port,
        }
    }

    #[test]
    fn forwards_a_connection_both_ways() {
        let clock = Clock::new();
        let fwd = loopback_forward(4433);
        let mut wire = user_wire(&clock, &[fwd]);
        let host = wire.listeners[0].0.local_addr().unwrap();
        let mut guest = Guest::new(clock.clone(), 4433);

        let mut client = TcpStream::connect(host).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        // More than one segment, so that windows and acknowledgements are used.
        let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).unwrap();

        let mut echoed = Vec::new();
        run(&mut wire, &mut guest, &clock, |_, _| {
            let mut buf = [0u8; 4096];
            if let Ok(n) = client.read(&mut buf) {
                echoed.extend_from_slice(&buf[..n]);
            }
            echoed.len() >= payload.len()
        });
        assert_eq!(echoed, payload);

        // The host closes, the guest follows, the connection goes away.
        drop(client);
        run(&mut wire, &mut guest, &clock, |w, g| {
            wire_closed(g) && w.open_connections() == 0
        });
    }

    fn wire_closed(guest: &Guest) -> bool {
        matches!(
            guest.sockets.get::<tcp::Socket>(guest.handle).state(),
            tcp::State::Closed | tcp::State::Listen | tcp::State::TimeWait
        )
    }

    #[test]
    fn answers_ping_and_arp_for_the_server_address() {
        let clock = Clock::new();
        let mut wire = user_wire(&clock, &[]);
        // ARP who-has 10.0.2.2 from the guest.
        let mut arp = vec![0xff; 6];
        arp.extend_from_slice(&[2, 0, 0, 0, 0, 9, 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&[
            2, 0, 0, 0, 0, 9, 10, 0, 2, 15, 0, 0, 0, 0, 0, 0, 10, 0, 2, 2,
        ]);
        wire.on_tx(&arp);
        clock.advance(1_000_000);
        let reply = std::iter::from_fn(|| wire.poll_rx())
            .next()
            .expect("an ARP reply");
        assert_eq!(&reply[12..14], &[0x08, 0x06]);
        assert_eq!(&reply[20..22], &[0, 2], "an ARP reply");
        assert_eq!(&reply[22..28], &[0x52, 0x54, 0x00, 0x12, 0x34, 0x02]);
    }

    #[test]
    fn dhcp_goes_to_the_dhcp_server() {
        let mut frame = vec![0u8; 14 + 20 + 8 + 4];
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[23] = 17;
        frame[14 + 20 + 2..14 + 20 + 4].copy_from_slice(&67u16.to_be_bytes());
        assert!(is_dhcp(&frame));
        frame[14 + 20 + 3] = 68;
        assert!(!is_dhcp(&frame), "port 68 is the client's");
        frame[23] = 6;
        assert!(!is_dhcp(&frame), "TCP is the stack's");
        assert!(!is_dhcp(&frame[..20]), "a short frame is nobody's");
    }

    #[test]
    fn binding_a_taken_port_fails() {
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let fwd = HostForward {
            bind: taken.local_addr().unwrap(),
            guest_port: 1,
        };
        assert!(UserWire::new(PxeConfig::new("", Vec::new()), Clock::new(), &[fwd]).is_err());
    }
}
