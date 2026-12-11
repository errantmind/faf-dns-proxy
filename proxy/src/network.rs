/*
FaF is a high performance DNS over TLS proxy
Copyright (C) 2022  James Bates

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

#[derive(Clone)]
pub struct UpstreamQuery {
   pub data: Vec<u8>,
   pub deadline: tokio::time::Instant,
}

pub enum UpstreamFailure {
   ForegroundQueue,
   BackgroundQueue,
   Connection,
   Write,
}

static UPSTREAM_FAILURES: [[std::sync::atomic::AtomicU64; 4]; crate::statics::DNS_SERVERS.len()] =
   [const { [const { std::sync::atomic::AtomicU64::new(0) }; 4] }; crate::statics::DNS_SERVERS.len()];

pub fn report_upstream_failure(upstream_dns_index: usize, failure: UpstreamFailure, error: impl std::fmt::Display) {
   let (stage, action) = match failure {
      UpstreamFailure::ForegroundQueue => ("foreground queue", "skipped resolver"),
      UpstreamFailure::BackgroundQueue => ("background queue", "skipped resolver"),
      UpstreamFailure::Connection => ("connection", "retrying"),
      UpstreamFailure::Write => ("write", "reconnecting"),
   };
   let count = UPSTREAM_FAILURES[upstream_dns_index][failure as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed).wrapping_add(1);
   if count.is_power_of_two() {
      eprintln!("Upstream {} {stage}: {error}; {action} ({count}x)", crate::statics::DNS_SERVERS[upstream_dns_index].socket_addr);
   }
}

#[cfg(target_os = "linux")]
static EBPF_CLIENT_MANAGER: once_cell::sync::OnceCell<crate::ebpf_client::EbpfClientManager> = once_cell::sync::OnceCell::new();

#[cfg(target_os = "linux")]
pub fn initialize_ebpf_client_manager() {
   let manager = crate::ebpf_client::EbpfClientManager::new();
   if crate::statics::ARGS.client_ident && !crate::statics::ARGS.force_netlink {
      manager.initialize();
   }
   EBPF_CLIENT_MANAGER.set(manager).ok();
}

pub async fn upstream_tls_handler(
   mut client_msg_rx: crate::work_queue::Receiver<UpstreamQuery>,
   mut background_msg_rx: crate::work_queue::Receiver<UpstreamQuery>,
   upstream_dns_index: usize,
   listener_addr: std::sync::Arc<tokio::net::UdpSocket>,
) {
   let tls_client_config = crate::tls::get_tls_client_config();
   let tls_connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_client_config)).early_data(true);
   let mut unsent_query = None;

   loop {
      let tls_stream = connect(&tls_connector, upstream_dns_index).await;
      let (read_half, write_half) = tokio::io::split(tls_stream);
      let (shutdown_writer_tx, shutdown_writer_rx) = tokio::sync::oneshot::channel();
      let (shutdown_reader_tx, shutdown_reader_rx) = tokio::sync::oneshot::channel();
      let mut write_handle = tokio::task::spawn(handle_writes(
         write_half,
         client_msg_rx,
         background_msg_rx,
         unsent_query,
         shutdown_writer_rx,
         upstream_dns_index,
      ));
      let mut read_handle = tokio::task::spawn(handle_reads(read_half, upstream_dns_index, listener_addr.clone(), shutdown_reader_rx));

      (client_msg_rx, background_msg_rx, unsent_query) = tokio::select! {
         write_result = &mut write_handle => {
            let _ = shutdown_reader_tx.send(true);
            read_handle.await.unwrap();
            write_result.unwrap()
         },
         read_result = &mut read_handle => {
            read_result.unwrap();
            let _ = shutdown_writer_tx.send(true);
            write_handle.await.unwrap()
         }
      };
   }
}

async fn handle_writes(
   mut write_half: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
   msg_rx: crate::work_queue::Receiver<UpstreamQuery>,
   background_msg_rx: crate::work_queue::Receiver<UpstreamQuery>,
   mut unsent_previous_query: Option<UpstreamQuery>,
   mut shutdown_writer_rx: tokio::sync::oneshot::Receiver<bool>,
   upstream_dns_index: usize,
) -> (crate::work_queue::Receiver<UpstreamQuery>, crate::work_queue::Receiver<UpstreamQuery>, Option<UpstreamQuery>) {
   loop {
      for _ in 0..64 {
         match shutdown_writer_rx.try_recv() {
            Ok(_) | Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
               let retry = unsent_previous_query.filter(|query| query.deadline > tokio::time::Instant::now());
               return (msg_rx, background_msg_rx, retry);
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => (),
         }

         let (query, background) = if let Some(query) = unsent_previous_query.take().or_else(|| msg_rx.try_recv()) {
            (query, false)
         } else if let Some(query) = background_msg_rx.try_recv() {
            (query, true)
         } else {
            tokio::select! {
               biased;
               _ = &mut shutdown_writer_rx => return (msg_rx, background_msg_rx, None),
               _ = msg_rx.notified() => (),
               _ = background_msg_rx.notified() => (),
            }
            continue;
         };

         if let Err(error) = write(&mut write_half, &query, &mut shutdown_writer_rx).await {
            match error {
               WriteError::Shutdown => (),
               WriteError::Timeout => report_upstream_failure(upstream_dns_index, UpstreamFailure::Write, "deadline expired"),
               WriteError::Io(error) => report_upstream_failure(upstream_dns_index, UpstreamFailure::Write, error),
            }
            let retry = !background && query.deadline > tokio::time::Instant::now();
            return (msg_rx, background_msg_rx, retry.then_some(query));
         }
      }
      tokio::task::yield_now().await;
   }
}

enum WriteError {
   Shutdown,
   Timeout,
   Io(std::io::Error),
}

async fn write(
   write_half: &mut tokio::io::WriteHalf<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
   query: &UpstreamQuery,
   shutdown_writer_rx: &mut tokio::sync::oneshot::Receiver<bool>,
) -> Result<(), WriteError> {
   use tokio::io::AsyncWriteExt;

   if query.deadline <= tokio::time::Instant::now() {
      return Ok(());
   }

   tokio::select! {
      biased;
      _ = shutdown_writer_rx => Err(WriteError::Shutdown),
      result = tokio::time::timeout_at(query.deadline, async {
         write_half.write_all(&query.data).await?;
         write_half.flush().await
      }) => match result {
         Ok(result) => result.map_err(WriteError::Io),
         Err(_) => Err(WriteError::Timeout),
      }
   }
}

async fn handle_reads(
   mut read_half: tokio::io::ReadHalf<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
   upstream_dns_index: usize,
   listener_addr: std::sync::Arc<tokio::net::UdpSocket>,
   mut shutdown_reader_rx: tokio::sync::oneshot::Receiver<bool>,
) {
   use tokio::io::AsyncReadExt;

   let mut response_buf = [0u8; crate::dns::MAX_DNS_MESSAGE_SIZE];

   loop {
      let mut length_prefix = [0u8; 2];

      let prefix_result = tokio::select! {
         shutdown_msg = &mut shutdown_reader_rx => {
            match shutdown_msg {
               Ok(_) | Err(_) => return,
            }
         },
         result = read_half.read_exact(&mut length_prefix) => result,
      };

      if prefix_result.is_err() {
         // The upstream closed the connection or the read failed before a
         // complete DNS-over-TCP length prefix was received.
         return;
      }

      let udp_segment_len = crate::dns::get_tcp_dns_size_prefix(&length_prefix);

      if udp_segment_len == 0 {
         // A zero-length DNS-over-TCP frame is invalid, but its complete
         // prefix has already been consumed. Ignore it without reconnecting.
         continue;
      }

      if udp_segment_len > crate::dns::MAX_DNS_MESSAGE_SIZE {
         // Skip responses above FaF's supported UDP payload size so we can
         // continue using this connection.
         let mut limited_reader = (&mut read_half).take(udp_segment_len as u64);
         let mut sink = tokio::io::sink();
         let discard_result = tokio::select! {
            shutdown_msg = &mut shutdown_reader_rx => {
               match shutdown_msg {
                  Ok(_) | Err(_) => return,
               }
            },
            result = tokio::io::copy(&mut limited_reader, &mut sink) => result,
         };

         match discard_result {
            Ok(bytes) if bytes == udp_segment_len as u64 => continue,
            _ => return,
         }
      }

      let body_result = tokio::select! {
         shutdown_msg = &mut shutdown_reader_rx => {
            match shutdown_msg {
               Ok(_) | Err(_) => return,
            }
         },
         result = read_half.read_exact(&mut response_buf[..udp_segment_len]) => result,
      };

      if body_result.is_err() {
         // The upstream closed the connection or the read failed before the
         // complete DNS response body was received.
         return;
      }

      let udp_segment_no_tcp_prefix = &response_buf[..udp_segment_len];

      let completion = {
         let Some(question) = crate::dns::ParsedQuestion::parse_response(udp_segment_no_tcp_prefix) else {
            // Keep the flight open so another upstream can still return a usable NOERROR or NXDOMAIN response.
            eprintln!(
               "Upstream DNS server {} returned an unusable or malformed response",
               crate::statics::DNS_SERVERS[upstream_dns_index].socket_addr
            );
            crate::stats::increment_refused(upstream_dns_index);
            continue;
         };
         // Atomically remove the in-flight query so only the first usable response is processed.
         crate::cache::in_flight_complete(&question)
      };

      // Scope for guards
      {
         if let Some(completion) = completion {
            if let Some(refresh_event) = completion.refresh_event {
               crate::refresh::schedule(refresh_event);
            }
            let in_flight = completion.entry;
            let dns_response = completion.dns_response;
            let saved_addr = in_flight.waiters.first().map(|waiter| waiter.client_addr);

            #[cfg(target_os = "linux")]
            let (client_pid_comm, lookup_method) = if crate::statics::ARGS.client_ident
               && let Some(saved_addr) = saved_addr
            {
               // Try eBPF fast path first
               if !crate::statics::ARGS.force_netlink
                  && let Some(manager) = EBPF_CLIENT_MANAGER.get()
                  && let Some(client_info) = manager.lookup_client_info(saved_addr)
               {
                  (Some((client_info.pid as i32, client_info.process_name)), client_info.lookup_method)
               } else {
                  let socket_info = crate::inspect_client::get_socket_info(&saved_addr);
                  if let Some(socket_info) = socket_info {
                     let stat = crate::inspect_client::find_pid_by_socket_inode(socket_info.header.inode as u64);
                     (stat.map(|s| (s.pid, s.comm)), "NETLINK")
                  } else {
                     (None, "NETLINK")
                  }
               }
            } else {
               (None, "")
            };

            let mut proxy_elapsed = None;
            let mut waiters = in_flight.waiters.into_iter();
            if let Some(first_waiter) = waiters.next() {
               let mut answer = udp_segment_no_tcp_prefix.to_vec();
               crate::dns::set_id_network_byte_order(first_waiter.client_id, &mut answer);
               let wrote_len_maybe = listener_addr.send_to(&answer, first_waiter.client_addr).await;
               proxy_elapsed = Some(first_waiter.received_at.elapsed());

               if let Ok(wrote_len) = wrote_len_maybe {
                  if wrote_len == 0 {
                     eprintln!("Failed to write response to the client. 0 bytes written at {}:{}", file!(), line!());
                  }
               } else {
                  eprintln!(
                     "Failed to write response to the client with error: {} at {}:{}",
                     wrote_len_maybe.unwrap_err(),
                     file!(),
                     line!()
                  );
               }

               if waiters.len() > 0 {
                  let listener_addr = listener_addr.clone();
                  tokio::task::spawn(async move {
                     for waiter in waiters {
                        crate::dns::set_id_network_byte_order(waiter.client_id, &mut answer);
                        if let Err(err) = listener_addr.send_to(&answer, waiter.client_addr).await {
                           eprintln!("Failed to write response to the client with error: {err}");
                        }
                     }
                  });
               }
            }

            if !crate::statics::ARGS.daemon
               && let Some(_saved_addr) = saved_addr
               && let Some(proxy_elapsed) = proxy_elapsed
            {
               let (fastest_count, refused_count) = crate::stats::increment_fastest(upstream_dns_index);
               let output = format!(
                  "{:>8.1} ms -> {:<50} {:>7} {:>3} {:>7} {:>15} {:<7} {:>7}",
                  proxy_elapsed.as_secs_f64() * 1_000.0,
                  dns_response.site_name,
                  dns_response.qtype_str,
                  dns_response.qclass_str,
                  format!("{}s", dns_response.ttl),
                  format!("{}", crate::statics::DNS_SERVERS[upstream_dns_index].socket_addr.ip()).as_str(),
                  format!("[{fastest_count}]"),
                  format!("[{refused_count}]"),
               );

               #[cfg(target_os = "linux")]
               let output = if crate::statics::ARGS.client_ident {
                  format!(
                     "{output} - {} ({}:{}) [{lookup_method}]",
                     client_pid_comm.map_or("UNKNOWN".to_string(), |(pid, comm)| format!("{pid}/{comm}")),
                     _saved_addr.ip(),
                     _saved_addr.port(),
                  )
               } else {
                  output
               };

               println!("{output}");
            }
         }
      }
   }
}

async fn connect(
   tls_connector: &tokio_rustls::TlsConnector,
   upstream_dns_index: usize,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
   let upstream_dns = crate::statics::DNS_SERVERS[upstream_dns_index];

   loop {
      let result = tokio::time::timeout(tokio::time::Duration::from_secs(5), async {
         let tcp_stream = tokio::net::TcpStream::connect(upstream_dns.socket_addr).await?;
         let _ = tcp_stream.set_nodelay(true);
         tls_connector.connect(tokio_rustls::rustls::pki_types::ServerName::try_from(upstream_dns.server_name).unwrap(), tcp_stream).await
      })
      .await;

      match result {
         Ok(Ok(stream)) => return stream,
         Ok(Err(error)) => report_upstream_failure(upstream_dns_index, UpstreamFailure::Connection, error),
         Err(_) => report_upstream_failure(upstream_dns_index, UpstreamFailure::Connection, "TCP/TLS timed out after 5s"),
      }
      tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
   }
}
