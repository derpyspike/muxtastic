//! ADS-B frames as AVR text over TCP (`[adsb] avr_enabled`).
//!
//! Every client gets one line per frame, `*8D4840D6202CC371C32CE0576098;`,
//! the raw output of dump1090 on port 30002. tar1090/readsb (`--net-connector
//! host,30002,raw_in`), Virtual Radar Server and similar tools read it.
//! Frames heard by two nodes (or arriving twice) are sent once.

use std::sync::Arc;

use muxtastic_core::adsb::avr_line;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tracing::{debug, info, warn};

/// Clients served at once.
const MAX_CLIENTS: usize = 16;

pub async fn run(
    database: Arc<muxtastic_web::Database>,
    host: String,
    port: u16,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener = match TcpListener::bind((host.as_str(), port)).await {
        Ok(listener) => listener,
        Err(error) => {
            warn!(%host, port, %error, "ADS-B AVR feed could not listen");
            return;
        }
    };
    info!(%host, port, "ADS-B AVR feed listening");
    let clients = Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((socket, peer)) = accepted else { continue };
                let Ok(permit) = Arc::clone(&clients).try_acquire_owned() else {
                    warn!(%peer, "ADS-B AVR feed full; refusing a client");
                    continue;
                };
                info!(%peer, "ADS-B AVR client connected");
                let frames = database.subscribe_adsb();
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    serve(socket, frames, shutdown).await;
                    drop(permit);
                    info!(%peer, "ADS-B AVR client disconnected");
                });
            }
        }
    }
}

async fn serve(
    mut socket: TcpStream,
    mut frames: broadcast::Receiver<muxtastic_web::adsb_db::AdsbFeedFrame>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            frame = frames.recv() => match frame {
                Ok(frame) if frame.first_copy => {
                    if socket.write_all(avr_line(&frame.frame).as_bytes()).await.is_err() {
                        return;
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    debug!(skipped, "ADS-B AVR client fell behind");
                }
                Err(broadcast::error::RecvError::Closed) => return,
            }
        }
    }
}
