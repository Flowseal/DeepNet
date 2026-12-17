use super::*;

type Groups = BTreeMap<String, (String, BTreeMap<String, usize>)>;

#[derive(Default)]
pub(super) struct Rows {
    packets: RefCell<Index>,
    connections: RefCell<Index>,
    groups: Groups,
    grouped: usize,
    group_revision: u64,
    unknown: &'static str,
}

#[derive(PartialEq)]
struct Scope {
    process: Option<String>,
    endpoint: Option<String>,
    connection: Option<u64>,
    revision: u64,
    filter: Option<u64>,
    search: String,
}

#[derive(Default)]
struct Index {
    scope: Option<Scope>,
    scanned: usize,
    indices: Arc<Vec<usize>>,
    dirty: Vec<usize>,
}

impl Index {
    fn update(
        &mut self,
        scope: Scope,
        count: usize,
        matches: impl Fn(usize, &Scope) -> bool,
    ) -> Arc<Vec<usize>> {
        if self.scope.as_ref() != Some(&scope) || self.scanned > count {
            *self = Self::default();
        }
        if !self.dirty.is_empty() || self.scanned < count {
            let rows = Arc::make_mut(&mut self.indices);
            self.dirty.sort_unstable();
            self.dirty.dedup();
            for i in self.dirty.drain(..) {
                if i < self.scanned {
                    match (rows.binary_search(&i), matches(i, &scope)) {
                        (Err(at), true) => rows.insert(at, i),
                        (Ok(at), false) => {
                            rows.remove(at);
                        }
                        _ => {}
                    }
                }
            }
            rows.extend((self.scanned..count).filter(|&i| matches(i, &scope)));
            self.scanned = count;
        }
        self.scope = Some(scope);
        self.indices.clone()
    }
}

impl Rows {
    pub fn filter_changed(&mut self) {
        self.packets.get_mut().scope = None;
        self.connections.get_mut().scope = None;
    }

    pub fn summary_changed(&mut self, position: usize) {
        let packets = self.packets.get_mut();
        if packets.scope.as_ref().is_some_and(|s| !s.search.is_empty()) {
            packets.dirty.push(position);
        }
    }

    pub fn filter_match(&mut self, position: usize, owners: &[usize]) {
        let packets = self.packets.get_mut();
        if position < packets.scanned && packets.scope.as_ref().is_some_and(|s| s.filter.is_some())
        {
            packets.dirty.push(position);
        }
        let connections = self.connections.get_mut();
        for &owner in owners {
            if owner < connections.scanned
                && connections.indices.binary_search(&owner).is_err()
                && connections.dirty.last() != Some(&owner)
            {
                connections.dirty.push(owner);
            }
        }
    }

    pub fn process_groups(
        &mut self,
        session: &Session,
        index: Option<&SessionIndex>,
        unknown: &'static str,
    ) -> &Groups {
        let revision = index.map_or(0, SessionIndex::scope_revision);
        if revision != self.group_revision || unknown != self.unknown {
            self.group_revision = revision;
            self.unknown = unknown;
            self.groups.clear();
            self.grouped = 0;
        }
        for c in &session.connections[self.grouped..] {
            let (_, endpoints) = self
                .groups
                .entry(process_key(c.process.as_ref()))
                .or_insert_with(|| {
                    let name = c
                        .process
                        .as_ref()
                        .map(|p| format!("{}  {}", p.name, p.pid))
                        .unwrap_or_else(|| unknown.into());
                    (name, BTreeMap::new())
                });
            *endpoints.entry(c.remote.to_string()).or_default() += 1;
        }
        self.grouped = session.connections.len();
        &self.groups
    }
}

impl DeepNet {
    fn scope(&self, packets: bool, display_filter: bool) -> Scope {
        let connection = match self.view {
            View::Connection(id) if packets => Some(id),
            _ => None,
        };
        let scoped = connection.is_some()
            || self.selected_process.is_some()
            || self.selected_endpoint.is_some();
        Scope {
            process: self.selected_process.clone(),
            endpoint: self.selected_endpoint.clone(),
            connection,
            revision: if scoped || self.visible_ids.is_some() {
                self.session_index
                    .as_ref()
                    .map_or(0, SessionIndex::scope_revision)
            } else {
                0
            },
            filter: (display_filter && self.visible_ids.is_some())
                .then_some(self.filter_generation),
            search: if packets {
                self.packet_search.to_lowercase()
            } else {
                String::new()
            },
        }
    }

    pub(super) fn packet_indices(&self) -> Arc<Vec<usize>> {
        self.scoped_packet_indices(true)
    }

    pub(super) fn scoped_packet_indices(&self, display_filter: bool) -> Arc<Vec<usize>> {
        let scope = self.scope(true, display_filter);
        if let Some(id) = scope.connection
            && scope.filter.is_none()
            && scope.search.is_empty()
        {
            let Some(connection) = self.session.connection(id) else {
                return Arc::default();
            };
            let mut rows = self.rows.packets.borrow_mut();
            if rows.scope.as_ref() != Some(&scope) {
                *rows = Index {
                    scope: Some(scope),
                    ..Index::default()
                };
            }
            let start = rows.scanned;
            if start < connection.packet_ids.len() {
                Arc::make_mut(&mut rows.indices).extend(
                    connection.packet_ids[start..]
                        .iter()
                        .filter_map(|&id| self.session.packets.position(id)),
                );
                rows.scanned = connection.packet_ids.len();
            }
            return rows.indices.clone();
        }
        let all = scope.connection.is_none() && scope.process.is_none() && scope.endpoint.is_none();
        self.rows
            .packets
            .borrow_mut()
            .update(scope, self.session.packets.len(), |i, scope| {
                if all && scope.filter.is_none() && scope.search.is_empty() {
                    return true;
                }
                let p = &self.session.packets[i];
                if scope.filter.is_some()
                    && self
                        .visible_ids
                        .as_ref()
                        .is_some_and(|ids| !ids.contains(&p.id))
                {
                    return false;
                }
                if !all
                    && !self.packet_owners(p.id).any(|c| {
                        scope
                            .connection
                            .map_or_else(|| self.connection_matches(c), |id| c.id == id)
                    })
                {
                    return false;
                }
                scope.search.is_empty()
                    || format!("{} {} {:?} {:?} {}", p.protocol, p.info, p.src, p.dst, p.id)
                        .to_lowercase()
                        .contains(&scope.search)
            })
    }

    pub(super) fn visible_connection_indices(&self) -> Arc<Vec<usize>> {
        self.rows.connections.borrow_mut().update(
            self.scope(false, true),
            self.session.connections.len(),
            |i, _| {
                let c = &self.session.connections[i];
                self.connection_matches(c)
                    && self
                        .visible_ids
                        .as_ref()
                        .is_none_or(|ids| c.packet_ids.iter().rev().any(|id| ids.contains(id)))
            },
        )
    }

    pub(super) fn packet_owners(&self, id: u64) -> impl Iterator<Item = &deepnet_core::Connection> {
        let index = self.session_index.as_ref();
        let connections = &self.session.connections;
        index
            .into_iter()
            .flat_map(move |idx| {
                self.session
                    .packets
                    .position(id)
                    .map_or(&[][..], |pos| idx.owners_at(pos))
            })
            .map(|&i| &connections[i])
            .chain(
                index
                    .is_none()
                    .then_some(connections)
                    .into_iter()
                    .flatten()
                    .filter(move |c| c.packet_ids.contains(&id)),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_appended_and_invalidated_positions_are_evaluated() {
        let app = DeepNet::empty(Preferences::default());
        let mut index = Index::default();
        let mut checks = RefCell::new(Vec::new());
        let original = index.update(app.scope(true, true), 100_000, |_, _| true);
        let same = index.update(app.scope(true, true), 100_000, |_, _| {
            panic!("unnecessary scan")
        });
        assert!(Arc::ptr_eq(&original, &same));
        index.dirty.extend([1, 1, 13]);
        let updated = index.update(app.scope(true, true), 100_003, |i, _| {
            checks.borrow_mut().push(i);
            i != 1
        });
        assert_eq!(*checks.get_mut(), [1, 13, 100000, 100001, 100002]);
        assert_eq!(updated.len(), 100002);
        assert_eq!(updated[1], 2);
        assert_eq!(original[1], 1);
    }

    #[test]
    fn late_matches_search_and_promoted_process_revise_both_tables() {
        let mut app = DeepNet::empty(Preferences::default());
        app.view = View::Packets;
        app.visible_ids = Some(HashSet::new());
        let mut packets = export::synthetic(&[65; 3500], false).unwrap();
        let mut final_packet = packets.pop().unwrap();
        let mut index = SessionIndex::default();
        index.append(&mut app.session, packets);
        app.session_index = Some(index);
        assert!(app.visible_connection_indices().is_empty());
        assert!(app.packet_indices().is_empty());
        for id in [2, 1] {
            app.visible_ids.as_mut().unwrap().insert(id);
            app.rows.filter_match(
                (id - 1) as usize,
                app.session_index
                    .as_ref()
                    .unwrap()
                    .owners_at((id - 1) as usize),
            );
        }
        assert_eq!(app.packet_indices().as_slice(), [0, 1]);
        assert_eq!(app.visible_connection_indices().as_slice(), [0]);
        app.packet_search = "reassembled".into();
        assert!(app.packet_indices().is_empty());
        app.session_index.as_ref().unwrap().update_summary(
            &mut app.session,
            2,
            "TLS".into(),
            "Reassembled".into(),
        );
        app.rows.summary_changed(1);
        assert_eq!(app.packet_indices().as_slice(), [1]);
        app.packet_search.clear();
        app.selected_process = Some("42:1".into());
        assert!(app.packet_indices().is_empty());
        assert!(app.visible_connection_indices().is_empty());
        final_packet.process = Some(deepnet_core::ProcessInfo {
            pid: 42,
            started_at: 1,
            ..Default::default()
        });
        app.session_index
            .as_mut()
            .unwrap()
            .append(&mut app.session, vec![final_packet]);
        assert_eq!(app.packet_indices().as_slice(), [0, 1]);
        assert_eq!(app.visible_connection_indices().as_slice(), [0]);
        app.view = View::Connection(1);
        assert_eq!(app.scoped_packet_indices(false).as_slice(), [0, 1, 2]);
        assert_eq!(app.packet_indices().as_slice(), [0, 1]);
    }
}
