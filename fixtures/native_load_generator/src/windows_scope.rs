use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::windows::io::{AsRawSocket, RawSocket},
    ptr,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW,
        MIB_UNICASTIPADDRESS_TABLE,
    },
    Networking::WinSock::{
        AF_INET, IP_UNICAST_IF, IPPROTO_IP, IpDadStatePreferred, SOCKET_ERROR, WSAGetLastError,
        getsockopt, setsockopt,
    },
};

/// Keeps the one-millisecond waits used by the finite serial probe local
/// to this generator. Each successful request has one matching release.
pub(crate) struct FiniteTimerPeriod;

impl FiniteTimerPeriod {
    pub(crate) fn request() -> io::Result<Self> {
        let result = unsafe { windows_sys::Win32::Media::timeBeginPeriod(1) };
        if result != 0 {
            return Err(io::Error::other(format!(
                "finite probe timer resolution request failed ({result})"
            )));
        }
        Ok(Self)
    }
}

impl Drop for FiniteTimerPeriod {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Media::timeEndPeriod(1) };
    }
}

pub(crate) struct Interface {
    name: String,
    index: u32,
    addresses: BTreeSet<Ipv4Addr>,
}

impl Interface {
    pub(crate) fn open(identity: &str, tunnel_address: Option<Ipv4Addr>) -> io::Result<Self> {
        let index = identity
            .parse::<u32>()
            .ok()
            .filter(|&index| index != 0)
            .ok_or_else(|| io::Error::other("interface must be a nonzero Windows IPv4 ifIndex"))?;
        let addresses = interface_ipv4(index)?;
        if addresses.is_empty() || tunnel_address.is_some_and(|ip| !addresses.contains(&ip)) {
            return Err(io::Error::other(
                "requested interface has no owned IPv4 source",
            ));
        }
        Ok(Self {
            name: index.to_string(),
            index,
            addresses,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn index(&self) -> u32 {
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
        if !destination.is_ipv4() || receive_buffer.is_some() {
            return Err(io::Error::other("unsupported Windows native TCP workload"));
        }
        let socket = TcpSocket::new_v4()?;
        self.bind_interface(socket.as_raw_socket())?;
        if let Some(source) = source {
            if !self.addresses.contains(&source) {
                return Err(io::Error::other(
                    "native TCP source is outside owned interface",
                ));
            }
            socket.bind(SocketAddr::from((source, 0)))?;
        }
        let stream = socket.connect(destination).await?;
        self.verify_interface(stream.as_raw_socket())?;
        let IpAddr::V4(actual) = stream.local_addr()?.ip() else {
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
        Ok((stream, None))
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
        let context = |operation, failure: io::Error| {
            io::Error::new(
                failure.kind(),
                format!(
                    "UDP {operation} at {local} on Windows ifIndex {}: {failure}",
                    self.index
                ),
            )
        };
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|failure| context("socket", failure))?;
        socket
            .set_nonblocking(true)
            .map_err(|failure| context("set nonblocking", failure))?;
        self.bind_interface(socket.as_raw_socket())
            .map_err(|failure| context("select IP_UNICAST_IF", failure))?;
        socket
            .bind(&local.into())
            .map_err(|failure| context("bind", failure))?;
        self.verify_interface(socket.as_raw_socket())
            .map_err(|failure| context("verify IP_UNICAST_IF", failure))?;
        let socket = UdpSocket::from_std(socket.into())
            .map_err(|failure| context("register Tokio socket", failure))?;
        if socket.local_addr()? != local {
            return Err(io::Error::other(
                "native UDP tuple differs from owned route",
            ));
        }
        Ok(socket)
    }

    fn bind_interface(&self, socket: RawSocket) -> io::Result<()> {
        let index = self.index.to_be();
        // SAFETY: WinSock reads one DWORD from a live buffer for the borrowed socket.
        let status = unsafe {
            setsockopt(
                usize::try_from(socket).map_err(io::Error::other)?,
                IPPROTO_IP,
                IP_UNICAST_IF,
                ptr::from_ref(&index).cast(),
                size_of::<u32>() as i32,
            )
        };
        if status == SOCKET_ERROR {
            return Err(winsock_error());
        }
        self.verify_interface(socket)
    }

    fn verify_interface(&self, socket: RawSocket) -> io::Result<()> {
        let mut index = 0_u32;
        let mut length = size_of::<u32>() as i32;
        // SAFETY: WinSock writes at most a DWORD to index and reports its length.
        let status = unsafe {
            getsockopt(
                usize::try_from(socket).map_err(io::Error::other)?,
                IPPROTO_IP,
                IP_UNICAST_IF,
                ptr::from_mut(&mut index).cast(),
                &mut length,
            )
        };
        if status == SOCKET_ERROR {
            return Err(winsock_error());
        }
        // IP_UNICAST_IF uses network order on set and host order on get.
        if length as usize != size_of::<u32>() || index != self.index {
            return Err(io::Error::other(
                "kernel did not retain requested IPv4 scope",
            ));
        }
        Ok(())
    }
}

fn winsock_error() -> io::Error {
    // SAFETY: the caller immediately follows a failed WinSock operation on this thread.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

struct UnicastTable(*mut MIB_UNICASTIPADDRESS_TABLE);

impl Drop for UnicastTable {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this pointer is the allocation returned by GetUnicastIpAddressTable.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}

fn interface_ipv4(index: u32) -> io::Result<BTreeSet<Ipv4Addr>> {
    let mut table = UnicastTable(ptr::null_mut());
    // SAFETY: the out-parameter is an initialized writable pointer slot.
    let status = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table.0) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if table.0.is_null() {
        return Err(io::Error::other(
            "Windows returned an empty unicast table pointer",
        ));
    }
    // SAFETY: on success the SDK returns NumEntries contiguous initialized rows
    // at its table field. The allocation outlives this slice and is freed once.
    let rows: &[MIB_UNICASTIPADDRESS_ROW] = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!((*table.0).Table).cast::<_>(),
            (*table.0).NumEntries as usize,
        )
    };
    Ok(rows
        .iter()
        .filter_map(|row| {
            // SAFETY: the active union field is selected by the family tag.
            if row.InterfaceIndex != index
                || row.DadState != IpDadStatePreferred
                || unsafe { row.Address.si_family } != AF_INET
            {
                return None;
            }
            let source =
                Ipv4Addr::from(unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
            (!source.is_unspecified() && !source.is_loopback()).then_some(source)
        })
        .collect())
}
