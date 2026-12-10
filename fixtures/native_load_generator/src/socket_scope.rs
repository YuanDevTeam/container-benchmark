use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, RawFd},
    ptr,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

pub(crate) struct Interface {
    name: String,
    index: libc::c_uint,
    addresses: BTreeSet<Ipv4Addr>,
}

impl Interface {
    pub(crate) fn open(name: &str, tunnel_address: Option<Ipv4Addr>) -> io::Result<Self> {
        let utun = name.strip_prefix("utun").is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
        });
        if name.len() >= libc::IFNAMSIZ || tunnel_address.is_some() != utun {
            return Err(io::Error::other(
                "interface does not match requested socket scope",
            ));
        }
        let c_name =
            CString::new(name).map_err(|_| io::Error::other("interface name contains NUL"))?;
        // SAFETY: c_name is NUL-terminated and remains live through the call.
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let addresses = interface_ipv4(c_name.as_c_str())?;
        if addresses.is_empty()
            || tunnel_address.is_some_and(|expected| !addresses.contains(&expected))
        {
            return Err(io::Error::other(
                "requested interface has no owned IPv4 source",
            ));
        }
        Ok(Self {
            name: name.to_owned(),
            index,
            addresses,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn index(&self) -> libc::c_uint {
        self.index
    }

    pub(crate) async fn connect(
        &self,
        source: Option<Ipv4Addr>,
        destination: SocketAddr,
    ) -> io::Result<TcpStream> {
        self.connect_with_receive_buffer(source, destination, None)
            .await
            .map(|(stream, _)| stream)
    }

    pub(crate) async fn connect_with_receive_buffer(
        &self,
        source: Option<Ipv4Addr>,
        destination: SocketAddr,
        receive_buffer: Option<u32>,
    ) -> io::Result<(TcpStream, Option<(u32, u32)>)> {
        let socket = TcpSocket::new_v4()?;
        self.bind_interface(socket.as_raw_fd())?;
        let calibrated = if let Some(requested) = receive_buffer {
            socket.set_recv_buffer_size(requested)?;
            Some(socket.recv_buffer_size()?)
        } else {
            None
        };
        if let Some(source) = source {
            socket.bind(SocketAddr::from((source, 0)))?;
        }
        let stream = socket.connect(destination).await?;
        self.verify_interface(stream.as_raw_fd())?;
        let local = stream.local_addr()?;
        let IpAddr::V4(actual) = local.ip() else {
            return Err(io::Error::other("native TCP source is not IPv4"));
        };
        if !self.addresses.contains(&actual)
            || source.is_some_and(|source| source != actual)
            || stream.peer_addr()? != destination
        {
            return Err(io::Error::other(
                "native TCP tuple differs from owned route",
            ));
        }
        let calibration = calibrated
            .map(|bytes| tcp_receive_window(stream.as_raw_fd()).map(|window| (bytes, window)))
            .transpose()?;
        Ok((stream, calibration))
    }

    pub(crate) fn bind_udp(&self, local: SocketAddr) -> io::Result<UdpSocket> {
        let IpAddr::V4(ip) = local.ip() else {
            return Err(io::Error::other("native UDP source is not IPv4"));
        };
        if !self.addresses.contains(&ip) {
            return Err(io::Error::other(
                "native UDP source is outside owned interface",
            ));
        }
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        self.bind_interface(socket.as_raw_fd())?;
        socket.bind(&local.into())?;
        self.verify_interface(socket.as_raw_fd())?;
        UdpSocket::from_std(socket.into())
    }

    fn bind_interface(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: fd is borrowed from a live IPv4 socket and the kernel receives
        // the address of a properly sized index that remains live for the call.
        let status = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                ptr::from_ref(&self.index).cast(),
                size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        self.verify_interface(fd)
    }

    fn verify_interface(&self, fd: RawFd) -> io::Result<()> {
        let mut selected: libc::c_uint = 0;
        let mut length = size_of::<libc::c_uint>() as libc::socklen_t;
        // SAFETY: both output buffers are writable for the reported lengths;
        // the caller holds the live IPv4 socket throughout this call.
        let status = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                ptr::from_mut(&mut selected).cast(),
                &mut length,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize != size_of::<libc::c_uint>() || selected != self.index {
            return Err(io::Error::other(
                "kernel did not retain requested IPv4 scope",
            ));
        }
        Ok(())
    }
}

fn tcp_receive_window(fd: RawFd) -> io::Result<u32> {
    // Darwin netinet/tcp.h. Only the stable scalar prefix through receive
    // window is read; the kernel reports how much data it copied out.
    const TCP_CONNECTION_INFO: libc::c_int = 0x106;
    let mut bytes = [0_u8; 512];
    let mut length = bytes.len() as libc::socklen_t;
    let offset = std::mem::offset_of!(libc::tcp_connection_info, tcpi_rcv_wnd);
    // SAFETY: the descriptor belongs to the live scoped stream. Both output
    // buffers are writable and the kernel is given their bounds.
    let status = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_CONNECTION_INFO,
            bytes.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if (length as usize) < offset + 4 {
        return Err(io::Error::other(
            "Darwin TCP receive window header incomplete",
        ));
    }
    Ok(u32::from_ne_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("four-byte window"),
    ))
}

struct InterfaceAddresses(*mut libc::ifaddrs);

impl Drop for InterfaceAddresses {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this is the original getifaddrs list, owned solely by us.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

fn interface_ipv4(name: &CStr) -> io::Result<BTreeSet<Ipv4Addr>> {
    let mut list = InterfaceAddresses(ptr::null_mut());
    // SAFETY: list.0 is a live, writable pointer slot for the returned list.
    if unsafe { libc::getifaddrs(&mut list.0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut result = BTreeSet::new();
    let mut current = list.0;
    // SAFETY: all entries, names and addresses are owned by list until it drops.
    while let Some(row) = unsafe { current.as_ref() } {
        current = row.ifa_next;
        if row.ifa_name.is_null()
            || row.ifa_addr.is_null()
            || row.ifa_flags & libc::IFF_UP as libc::c_uint == 0
            || row.ifa_flags & libc::IFF_LOOPBACK as libc::c_uint != 0
        {
            continue;
        }
        let name_matches = unsafe { CStr::from_ptr(row.ifa_name) } == name;
        let family = unsafe { (*row.ifa_addr).sa_family };
        if name_matches && i32::from(family) == libc::AF_INET {
            let address = unsafe { &*row.ifa_addr.cast::<libc::sockaddr_in>() };
            result.insert(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()));
        }
    }
    Ok(result)
}
