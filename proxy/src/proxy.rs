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


pub async fn go(port: u16) {
   let proxy = tokio::task::spawn(async move {
      let listener_socket = {
         let listener_addr = std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, port);
         std::sync::Arc::new(tokio::net::UdpSocket::bind(listener_addr).await.unwrap())
      };

      let mut tx_channels: Vec<crate::work_queue::Sender<crate::network::UpstreamQuery>> =
         Vec::with_capacity(crate::statics::DNS_SERVERS.len());
      let mut background_tx_channels = Vec::with_capacity(crate::statics::DNS_SERVERS.len());

      for (dns_server_index, _) in crate::statics::DNS_SERVERS.iter().enumerate() {
         let (tx, rx) = crate::work_queue::bounded::<crate::network::UpstreamQuery>(8_192);
         let (background_tx, background_rx) = crate::work_queue::bounded::<crate::network::UpstreamQuery>(64);
         tokio::task::spawn(crate::network::upstream_tls_handler(rx, background_rx, dns_server_index, listener_socket.clone()));
         tx_channels.push(tx);
         background_tx_channels.push(background_tx);
      }

      let (refresh_tx, refresh_rx) =
         crate::work_queue::bounded::<crate::cache::RefreshEvent>(crate::statics::BACKGROUND_REFRESH_ACTIVE_LIMIT);
      crate::refresh::start(refresh_tx, refresh_rx, background_tx_channels);

      // Initialize eBPF client identification before starting main loop
      #[cfg(target_os = "linux")]
      crate::network::initialize_ebpf_client_manager();

      {
         let listener_socket = listener_socket.clone();
         tokio::task::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(100));
            loop {
               interval.tick().await;
               for expired in crate::cache::in_flight_take_expired(tokio::time::Instant::now()) {
                  if let Some(refresh_event) = expired.refresh_event {
                     crate::refresh::schedule(refresh_event);
                  }
                  let entry = expired.entry;
                  let mut waiters = entry.waiters.into_iter();
                  let Some(first_waiter) = waiters.next() else {
                     continue;
                  };
                  let mut response = entry.query_template;
                  let question_len = response.len() - 12;
                  response.resize(response.len() + entry.settings.map_or(0, crate::dns::QuerySettings::opt_len), 0);
                  let Some(response_len) = crate::dns::create_servfail_response(&mut response, question_len, entry.settings) else {
                     continue;
                  };
                  response.truncate(response_len);
                  crate::dns::set_id_network_byte_order(first_waiter.client_id, &mut response);
                  if let Err(err) = listener_socket.send_to(&response, first_waiter.client_addr).await {
                     eprintln!("Failed to send timed out response to the client with error: {err}");
                  }

                  if waiters.len() > 0 {
                     let listener_socket = listener_socket.clone();
                     tokio::task::spawn(async move {
                        for waiter in waiters {
                           crate::dns::set_id_network_byte_order(waiter.client_id, &mut response);
                           if let Err(err) = listener_socket.send_to(&response, waiter.client_addr).await {
                              eprintln!("Failed to send timed out response to the client with error: {err}");
                           }
                        }
                     });
                  }
               }
            }
         });
      }

      // Reserve 2 bytes for the DNS-over-TCP length prefix.
      let mut query_buf = vec![0; crate::dns::MAX_DNS_MESSAGE_SIZE + 3];

      // Print header for DNS output when not in daemon mode
      if !crate::statics::ARGS.daemon {
         #[cfg(target_os = "linux")]
         let header = if crate::statics::ARGS.client_ident {
            format!(
               "{:>11} -> {:<50} {:>7} {:>3} {:>7} {:^23} {:>7} - {:^40}",
               "PROXY TIME", "DOMAIN", "TYPE", "CLS", "TTL", "UPSTREAM", "REF", "PROCESS (CLIENT) [METHOD]"
            )
         } else {
            format!("{:>11} -> {:<50} {:>7} {:>3} {:>7} {:^23} {:>7}", "PROXY TIME", "DOMAIN", "TYPE", "CLS", "TTL", "UPSTREAM", "REF")
         };

         #[cfg(not(target_os = "linux"))]
         let header =
            format!("{:>11} -> {:<50} {:>7} {:>3} {:>7} {:^23} {:>7}", "PROXY TIME", "DOMAIN", "TYPE", "CLS", "TTL", "UPSTREAM", "REF");

         println!("{header}");
         println!("{}", "=".repeat(header.len()));
         crate::stats::start_reporter();
      }

      loop {
         // We reserve the first 2 bytes for the message length which is required for DNS over TCP
         let (read_bytes, client_addr) = match listener_socket.recv_from(&mut query_buf[2..]).await {
            Ok(res) => res,
            Err(err) => {
               println!("{err}");
               continue;
            }
         };
         let received_at = tokio::time::Instant::now();
         if read_bytes > crate::dns::MAX_DNS_MESSAGE_SIZE {
            continue;
         }
         let udp_segment = &mut query_buf[2..read_bytes + 2];
         let (id, question, settings) = {
            let Some(question) = crate::dns::ParsedQuestion::parse(udp_segment) else {
               continue;
            };
            (question.id(), question.cache_key(), question.settings())
         };
         let current_time = tokio::time::Instant::now();

         // First check the ANSWER cache and respond immediately if we already have an answer to the query.
         // Scheduling is nonblocking; a full refresh queue never delays the cache-hit path.
         if let Some(settings) = settings
            && let Some(cached_response) =
               crate::cache::answer_cache_get_for_client(&crate::cache::CacheKeyRef { question, settings }, current_time)
         {
            if let Some(refresh_event) = cached_response.refresh_event {
               crate::refresh::schedule(refresh_event);
            }
            let cache_hits = crate::stats::increment_cache_hit();
            let mut answer = cached_response.answer;
            crate::dns::set_id_network_byte_order(id, &mut answer);
            let wrote_len_maybe = listener_socket.send_to(&answer, &client_addr).await;

            let Ok(wrote_len) = wrote_len_maybe else {
               eprintln!(
                  "Failed to write cached response to the client with error: {} at {}:{}",
                  wrote_len_maybe.unwrap_err(),
                  file!(),
                  line!()
               );
               continue;
            };
            if wrote_len == 0 {
               eprintln!("Failed to write response to the client. 0 bytes written at {}:{}", file!(), line!());
               continue;
            }

            if !crate::statics::ARGS.daemon && crate::statics::ARGS.charts && cache_hits >= 16 && crate::util::is_power_of_2(cache_hits) {
               tokio::task::spawn(async move {
                  let mut elapsed_ms_vec = crate::cache::answer_cache_latencies();
                  if elapsed_ms_vec.len() > 25 {
                     elapsed_ms_vec.sort_unstable();
                     if let Err(err) = crate::chart::generate_log_chart(elapsed_ms_vec) {
                        eprintln!("Failed to generate chart with error: {err}");
                     }
                  }
               });
            }
            continue;
         }

         let std::net::SocketAddr::V4(client_addr_ipv4) = client_addr else { std::unreachable!() };
         let registration = crate::cache::in_flight_register(
            question,
            settings,
            udp_segment,
            crate::cache::InFlightWaiter { client_addr: client_addr_ipv4, client_id: id, received_at },
            current_time,
         );

         match registration {
            crate::cache::InFlightRegistration::Cached(cached_response) => {
               crate::stats::increment_cache_hit();
               if let Some(refresh_event) = cached_response.refresh_event {
                  crate::refresh::schedule(refresh_event);
               }
               let mut answer = cached_response.answer;
               crate::dns::set_id_network_byte_order(id, &mut answer);
               if let Err(err) = listener_socket.send_to(&answer, client_addr_ipv4).await {
                  eprintln!("Failed to write cached response to the client with error: {err}");
               }
            }
            crate::cache::InFlightRegistration::Joined | crate::cache::InFlightRegistration::PromotedBackground => {
               crate::stats::increment_cache_miss();
            }
            crate::cache::InFlightRegistration::Overflow => {
               crate::stats::increment_cache_miss();
               let question_len = question.len();
               let Some(response_len) = crate::dns::create_servfail_response(udp_segment, question_len, settings) else {
                  continue;
               };
               if let Err(err) = listener_socket.send_to(&udp_segment[..response_len], client_addr_ipv4).await {
                  eprintln!("Failed to send overloaded response to the client with error: {err}");
               }
            }
            crate::cache::InFlightRegistration::Leader { upstream_id, deadline } => {
               crate::stats::increment_cache_miss();
               let question_len = question.len();
               crate::dns::set_id_network_byte_order(upstream_id, udp_segment);

               query_buf[..2].copy_from_slice(&(read_bytes as u16).to_be_bytes());
               let query = crate::network::UpstreamQuery { data: query_buf[0..read_bytes + 2].to_vec(), deadline };
               let mut sends = 0;
               for (upstream_dns_index, tx) in tx_channels.iter().enumerate() {
                  if tx.try_send(query.clone()) {
                     sends += 1;
                  } else {
                     crate::network::report_upstream_failure(upstream_dns_index, crate::network::UpstreamFailure::ForegroundQueue, "full");
                  }
               }
               if sends == 0
                  && let Some(entry) = crate::cache::in_flight_cancel(&query.data[14..14 + question_len], upstream_id)
               {
                  let response = &mut query_buf[2..read_bytes + 2];
                  let Some(response_len) = crate::dns::create_servfail_response(response, question_len, settings) else {
                     continue;
                  };
                  for waiter in entry.waiters {
                     crate::dns::set_id_network_byte_order(waiter.client_id, response);
                     if let Err(err) = listener_socket.send_to(&response[..response_len], waiter.client_addr).await {
                        eprintln!("Failed to send overloaded response to the client with error: {err}");
                     }
                  }
               }
            }
         }
      }
   });

   proxy.await.unwrap();
}
