use super::*;

const SUMMARY_BUDGET: usize = 4096;

impl DeepNet {
    fn summary_waker(&self) -> impl Fn() + Send + Sync + 'static {
        let pending = self.summary_wake.clone();
        let wake = self.wake.clone();
        move || {
            if let Some(ctx) = &wake
                && !pending.swap(true, Ordering::AcqRel)
            {
                ctx.request_repaint();
            }
        }
    }

    fn summaries(
        &self,
        stream: Option<&deepnet_engine::LiveDissector>,
    ) -> Vec<anyhow::Result<deepnet_engine::PacketSummary>> {
        let Some(stream) = stream else {
            return Vec::new();
        };
        let batch: Vec<_> = stream.events.try_iter().take(SUMMARY_BUDGET).collect();
        if batch.len() == SUMMARY_BUDGET
            && let Some(ctx) = &self.wake
        {
            ctx.request_repaint();
        }
        batch
    }

    pub(super) fn begin_live(&mut self, handle: &deepnet_engine::CaptureHandle) {
        self.session_index = Some(deepnet_core::SessionIndex::new(
            &deepnet_engine::local_addresses(),
        ));
        let wake = self.wake.clone();
        handle.set_waker(move || {
            if let Some(ctx) = &wake {
                ctx.request_repaint();
            }
        });
        let wake = self.summary_waker();
        self.live_dissector = self.engine.clone().as_ref().and_then(|engine| {
            match deepnet_engine::LiveDissector::start(engine, &self.opts(), wake) {
                Ok(d) => Some(d),
                Err(e) => {
                    self.notice = e.to_string();
                    None
                }
            }
        });
        self.live_filter = None;
    }
    pub(super) fn poll_live(&mut self) {
        let events = self
            .capture
            .as_ref()
            .or(self.stopped_capture.as_ref())
            .map(|h| h.take_live_events())
            .unwrap_or_default();
        let mut incoming = Vec::new();
        for event in events {
            match event {
                deepnet_engine::CaptureEvent::Packets(packets) => incoming.extend(packets),
                deepnet_engine::CaptureEvent::Error(error) => self.error = error,
            }
        }
        if !incoming.is_empty() {
            if let Some(handle) = self.capture.as_ref().or(self.stopped_capture.as_ref()) {
                handle.annotate_processes(&mut incoming);
            }
            if let Some(dissector) = &self.live_dissector
                && let Err(error) = dissector.push(incoming.clone())
            {
                self.notice = error.to_string();
            }
            if let Some(filter) = &self.live_filter
                && let Err(error) = filter.push(incoming.clone())
            {
                self.notice = error.to_string();
            }
            if let Some(index) = &mut self.session_index {
                index.append(&mut self.session, incoming);
            }
        }
        self.summary_wake.store(false, Ordering::Release);
        let summaries = self.summaries(self.live_dissector.as_ref());
        for summary in summaries {
            match summary {
                Ok(summary) => {
                    let color = summary.color;
                    if let Some(position) = self.session.packets.position(summary.id) {
                        self.rows.summary_changed(position);
                        if let Some(index) = &self.session_index
                            && self.session.packets[position].protocol != summary.protocol
                        {
                            // Late protocol identification can change a DPI result even
                            // if the number of frames in the connection has not changed.
                            for &i in index.owners_at(position) {
                                let connection = &self.session.connections[i];
                                if self
                                    .dpi_cache
                                    .get(&connection.id)
                                    .is_some_and(|(count, _)| *count == connection.packet_ids.len())
                                {
                                    self.dpi_cache.remove(&connection.id);
                                }
                                if self.dpi_pending == Some(connection.id) {
                                    self.dpi_invalidated = true;
                                }
                            }
                        }
                    }
                    if let Some(index) = &self.session_index {
                        index.update_summary(
                            &mut self.session,
                            summary.id,
                            summary.protocol,
                            summary.info,
                        );
                        index.update_color(&mut self.session, summary.id, color);
                        index.update_server_names(
                            &mut self.session,
                            summary.id,
                            summary.server_names,
                        );
                    }
                }
                Err(error) => self.notice = error.to_string(),
            }
        }
        let matched = self.summaries(self.live_filter.as_ref());
        for summary in matched {
            match summary {
                Ok(summary) => {
                    if self
                        .visible_ids
                        .get_or_insert_with(HashSet::new)
                        .insert(summary.id)
                        && let Some(index) = &self.session_index
                        && let Some(position) = self.session.packets.position(summary.id)
                    {
                        self.rows.filter_match(position, index.owners_at(position));
                    }
                }
                Err(error) => self.error = error.to_string(),
            }
        }
    }
    pub(super) fn launch_live_filter(&mut self, query: String) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let mut opts = self.opts();
        opts.display_filter = query.clone();
        let generation = self.filter_generation;
        let wake = self.summary_waker();
        self.launch(move || {
            Job::LiveFilter(
                generation,
                query.clone(),
                (move || {
                    engine.validate_filter(&query)?;
                    deepnet_engine::LiveDissector::start(&engine, &opts, wake)
                })(),
            )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_replay_keeps_frame_numbers_when_live_packets_follow_history() {
        let engine = Engine::discover().unwrap();
        let template = export::synthetic(b"frame", true).unwrap().remove(0);
        let packets = (1..=600)
            .map(|id| {
                let mut p = template.clone();
                p.id = id;
                p
            })
            .collect();
        let session = Session::index_packets(packets, &[]);
        let opts = AnalysisOptions {
            display_filter: "frame.number in {256, 257, 600, 601}".into(),
            ..Default::default()
        };
        let filter = deepnet_engine::LiveDissector::start(&engine, &opts, || {}).unwrap();
        filter.push_history(session.packets).unwrap();
        filter.push(vec![template]).unwrap();
        for id in [256, 257, 600, 601] {
            assert_eq!(
                filter
                    .events
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .unwrap()
                    .id,
                id
            );
        }
    }
}
