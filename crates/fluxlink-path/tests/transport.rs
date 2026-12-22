use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    ConnectionPath, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};
use tokio::time::timeout;

const TRANSFER: usize = 4 * 1024 * 1024;

fn endpoint(server: Option<noq::ServerConfig>) -> std::io::Result<noq::Endpoint> {
    noq::Endpoint::new(
        build_endpoint_config(),
        server,
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Arc::new(noq::TokioRuntime),
    )
}

#[tokio::test]
async fn bulk_receiver_acknowledges_only_a_fraction_of_packets()
-> Result<(), Box<dyn std::error::Error>> {
    let sender = Identity::from_seed([1; 32])?;
    let receiver = Identity::from_seed([2; 32])?;
    let transport = || build_transport_config(false, ConnectionPath::Direct);
    let listener = endpoint(Some(receiver.server_config(None, transport()?)?))?;
    let dialer = endpoint(None)?;
    let tls = sender.client_config(receiver.peer_id(), transport()?)?;
    let sni = rpk_sni_for_peer(receiver.peer_id())?;
    let dial = dialer.connect_with(tls, listener.local_addr()?, &sni.to_str())?;
    let exercise = async {
        let accept = async {
            listener
                .accept()
                .await
                .ok_or("listener closed")?
                .await
                .map_err(Box::<dyn std::error::Error>::from)
        };
        let (outgoing, incoming) = tokio::try_join!(async { Ok(dial.await?) }, accept)?;
        let send = async {
            let mut stream = outgoing.open_uni().await?;
            stream.write_all(&vec![7; TRANSFER]).await?;
            stream.finish()?;
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let receive = async {
            let mut stream = incoming.accept_uni().await?;
            Ok(stream.read_to_end(TRANSFER).await?.len())
        };
        let ((), total) = tokio::try_join!(send, receive)?;
        assert_eq!(total, TRANSFER);
        let stats = incoming.stats();
        let acks = stats.frame_tx.acks.saturating_add(stats.frame_tx.path_acks);
        let packets = stats.udp_rx.datagrams;
        // Without the extension the receiver acknowledges every second packet.
        assert!(
            acks > 0 && acks.saturating_mul(4) < packets,
            "{acks} ACK frames for {packets} datagrams"
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    timeout(Duration::from_secs(20), exercise).await?
}
