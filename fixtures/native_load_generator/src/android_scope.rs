//! Per-socket Android Network selection. Never bind the entire process.
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::AsRawFd,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

#[link(name = "android")]
unsafe extern "C" {
    fn android_setsocknetwork(network: u64, fd: libc::c_int) -> libc::c_int;
}

pub(crate) struct Interface {
    network: u64,
    source: Option<Ipv4Addr>,
}

impl Interface {
    pub(crate) fn new(network: u64, source: Option<Ipv4Addr>) -> io::Result<Self> {
        if network == 0 {
            return Err(io::Error::other("an explicit Android Network is required"));
        }
        Ok(Self { network, source })
    }

    fn select(&self, socket: &impl AsRawFd) -> io::Result<()> {
        // SAFETY: the socket remains live for the duration of the NDK call.
        if unsafe { android_setsocknetwork(self.network, socket.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) async fn connect(
        &self,
        source: Option<Ipv4Addr>,
        destination: SocketAddr,
    ) -> io::Result<TcpStream> {
        if source != self.source {
            return Err(io::Error::other("wrong Android TCP socket scope"));
        }
        let socket = TcpSocket::new_v4()?;
        self.select(&socket)?;
        if let Some(source) = source {
            socket.bind((source, 0).into())?;
        }
        let stream = socket.connect(destination).await?;
        let local = stream.local_addr()?.ip();
        let vpn_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        if stream.peer_addr()? != destination
            || source.is_some_and(|ip| local != ip)
            || (source.is_none() && local == vpn_ip)
        {
            return Err(io::Error::other(
                "Android TCP addresses differ from the selected network",
            ));
        }
        Ok(stream)
    }

    pub(crate) async fn connect_with_receive_buffer(
        &self,
        source: Option<Ipv4Addr>,
        destination: SocketAddr,
        receive_buffer: Option<u32>,
    ) -> io::Result<(TcpStream, Option<(u32, u32)>)> {
        if receive_buffer.is_some() {
            return Err(io::Error::other("slow reads require the macOS client"));
        }
        self.connect(source, destination)
            .await
            .map(|stream| (stream, None))
    }

    pub(crate) fn bind_udp(&self, local: SocketAddr) -> io::Result<UdpSocket> {
        if self.source.map(IpAddr::V4) != Some(local.ip()) {
            return Err(io::Error::other("wrong Android UDP socket scope"));
        }
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        self.select(&socket)?;
        socket.set_nonblocking(true)?;
        socket.bind(&local.into())?;
        UdpSocket::from_std(socket.into())
    }
}
