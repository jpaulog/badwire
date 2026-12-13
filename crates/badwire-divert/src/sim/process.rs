// SPDX-License-Identifier: MIT OR Apache-2.0
//! The simulated process source.

use std::sync::Mutex;

use badwire_core::{Endpoint, Nanos, ProcessInfo, ProcessKey};

use super::{Timeline, VirtualClock, lock};
use crate::{
    BackendError, EndpointEvent, EndpointEventKind, EndpointOwner, ProcessEvent, ProcessSource,
    Recv,
};

/// An event in a [`SimProcessSource`]'s script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimProcessEvent {
    /// The virtual time at which [`ProcessSource::recv`] hands the event
    /// over.
    pub deliver_at: Nanos,
    /// The event. Its own time is when it happened, which may be earlier
    /// than `deliver_at`.
    pub event: ProcessEvent,
}

impl SimProcessEvent {
    /// An event delivered at the time it happened.
    #[must_use]
    pub fn new(event: ProcessEvent) -> Self {
        Self { deliver_at: event.at(), event }
    }

    /// The same event, delivered at `deliver_at` instead: user mode learns
    /// of it later than it happened.
    #[must_use]
    pub fn delivered_at(mut self, deliver_at: Nanos) -> Self {
        self.deliver_at = deliver_at;
        self
    }
}

/// A process in a [`SimProcessSource`]'s process table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimProcess {
    /// The identity [`ProcessSource::identify`] returns while the process
    /// runs.
    pub info: ProcessInfo,
    /// The virtual time at which the process starts.
    pub started_at: Nanos,
    /// The virtual time at which the process exits, if it does.
    pub exited_at: Option<Nanos>,
}

impl SimProcess {
    /// Whether the process is running at `now`.
    fn runs_at(&self, now: Nanos) -> bool {
        self.started_at <= now && self.exited_at.is_none_or(|exit| now < exit)
    }
}

#[derive(Debug, Default)]
struct State {
    script: Timeline<ProcessEvent>,
    /// Every scripted socket and flow event, delivered or not: what the
    /// simulated system itself knows.
    history: Vec<EndpointEvent>,
    /// Endpoints that were open before the script starts.
    existing: Vec<EndpointOwner>,
    processes: Vec<SimProcess>,
    /// Processes `identify` has returned, whose exit the source reports.
    watched: Vec<ProcessKey>,
    shut_down: bool,
}

impl State {
    /// The system's owner tables at `now`: the endpoints open before the
    /// script, changed by every event that has happened by `now`, whether
    /// or not it has been delivered.
    fn owners_at(&self, now: Nanos) -> Vec<EndpointOwner> {
        let mut happened: Vec<&EndpointEvent> =
            self.history.iter().filter(|event| event.at <= now).collect();
        // A stable sort: events at the same instant apply in script order.
        happened.sort_by_key(|event| event.at);

        let mut owners = self.existing.clone();
        for event in happened {
            owners.retain(|owner| owner.endpoint != event.endpoint);
            match event.kind {
                EndpointEventKind::Bind
                | EndpointEventKind::Connect
                | EndpointEventKind::Listen
                | EndpointEventKind::Accept
                | EndpointEventKind::FlowEstablished => {
                    owners.push(EndpointOwner { endpoint: event.endpoint, pid: event.pid });
                }
                EndpointEventKind::Close | EndpointEventKind::FlowDeleted => {}
            }
        }
        owners
    }
}

/// A [`ProcessSource`] with no operating system behind it: scripted socket
/// and flow events on a [`VirtualClock`], and a process table the test
/// fills in.
///
/// [`recv`](ProcessSource::recv) never blocks. It hands over the events
/// whose delivery time has been reached and returns [`Recv::Idle`] when
/// none has.
///
/// The queries answer from what has happened by the clock's time, not from
/// what has been delivered. An event scripted to be delivered late is
/// therefore already visible to [`owner_of`](ProcessSource::owner_of) and
/// [`snapshot`](ProcessSource::snapshot), as it is on a real system, where
/// the owner tables are ahead of the event stream.
///
/// The simulated system keeps its owner tables by these rules, and no
/// others. They are a model for tests, not a description of Windows:
///
/// - A bind, connect, listen, accept or flow-established event makes its
///   process the owner of exactly the endpoint in the event.
/// - A close or flow-deleted event removes exactly the endpoint in the
///   event.
/// - A process that exits keeps its endpoints until the script closes
///   them.
/// - [`owner_of`](ProcessSource::owner_of) answers with the owner of the
///   flow itself; failing that, of the socket bound to its local address
///   and port; failing that, of a socket bound to that port on every
///   local address of the same family.
///
/// ```
/// use badwire_core::{Endpoint, Nanos};
/// use badwire_divert::sim::{SimProcessEvent, SimProcessSource, VirtualClock};
/// use badwire_divert::{EndpointEvent, EndpointEventKind, ProcessEvent, ProcessSource, Recv};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let clock = VirtualClock::new();
/// let source = SimProcessSource::new(clock.clone());
///
/// // A bind at 1 ms that user mode hears of only at 4 ms.
/// let endpoint = Endpoint {
///     protocol: 17,
///     local_addr: "10.0.0.1".parse()?,
///     local_port: 5000,
///     remote: None,
/// };
/// let bind = ProcessEvent::Endpoint(EndpointEvent {
///     at: Nanos::from_millis(1),
///     kind: EndpointEventKind::Bind,
///     pid: 4312,
///     endpoint,
/// });
/// source.push(SimProcessEvent::new(bind).delivered_at(Nanos::from_millis(4)));
///
/// // At 2 ms the event has not been delivered, but the system knows.
/// clock.advance_to(Nanos::from_millis(2));
/// let mut events = Vec::new();
/// assert_eq!(source.recv(&mut events)?, Recv::Idle);
/// assert_eq!(source.owner_of(&endpoint)?, Some(4312));
///
/// clock.advance_to(Nanos::from_millis(4));
/// assert_eq!(source.recv(&mut events)?, Recv::Ready(1));
/// assert_eq!(events, [bind]);
/// # Ok(())
/// # }
/// ```
// TODO(interface-questions Q23): these owner-table rules are this draft's
// model; M5 must check them against Windows.
#[derive(Debug)]
pub struct SimProcessSource {
    clock: VirtualClock,
    state: Mutex<State>,
}

impl SimProcessSource {
    /// A source with an empty script and an empty process table, on
    /// `clock`.
    #[must_use]
    pub fn new(clock: VirtualClock) -> Self {
        Self { clock, state: Mutex::default() }
    }

    /// Adds an event to the script. Events are delivered in `deliver_at`
    /// order, and those due at the same instant in the order they were
    /// added. An event added after a shutdown is never delivered, but a
    /// socket or flow event still changes the owner tables.
    pub fn push(&self, event: SimProcessEvent) {
        let mut state = lock(&self.state);
        if let ProcessEvent::Endpoint(endpoint_event) = event.event {
            state.history.push(endpoint_event);
        }
        if !state.shut_down {
            state.script.insert(event.deliver_at, event.event);
        }
    }

    /// Adds an endpoint that is already open when the script starts: the
    /// event stream never reports it, and only
    /// [`snapshot`](ProcessSource::snapshot) and
    /// [`owner_of`](ProcessSource::owner_of) show it.
    pub fn add_existing(&self, owner: EndpointOwner) {
        lock(&self.state).existing.push(owner);
    }

    /// Adds a process to the process table.
    ///
    /// If it has an exit time, the source delivers
    /// [`ProcessEvent::Exited`] for it at that time, but only if
    /// [`identify`](ProcessSource::identify) returned the process while it
    /// ran: a source watches only the processes it was asked about.
    ///
    /// A process ID may be used again by a later process whose lifetime
    /// does not overlap, as the operating system does.
    pub fn add_process(&self, process: SimProcess) {
        lock(&self.state).processes.push(process);
    }

    /// The virtual time at which the next event is due, or `None` when the
    /// script has run out. A time that is not in the future means an event
    /// is waiting now.
    #[must_use]
    pub fn next_delivery(&self) -> Option<Nanos> {
        lock(&self.state).script.next_delivery()
    }

    /// How many scripted events are still to be received.
    #[must_use]
    pub fn pending(&self) -> usize {
        lock(&self.state).script.len()
    }
}

impl ProcessSource for SimProcessSource {
    fn recv(&self, out: &mut Vec<ProcessEvent>) -> Result<Recv, BackendError> {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        let mut received = 0;
        while let Some(event) = state.script.pop_due(now) {
            out.push(event);
            received += 1;
        }
        Ok(match received {
            0 if state.shut_down && state.script.len() == 0 => Recv::Closed,
            0 => Recv::Idle,
            received => Recv::Ready(received),
        })
    }

    fn snapshot(&self, out: &mut Vec<EndpointOwner>) -> Result<(), BackendError> {
        let now = self.clock.now();
        out.extend(lock(&self.state).owners_at(now));
        Ok(())
    }

    fn owner_of(&self, endpoint: &Endpoint) -> Result<Option<u32>, BackendError> {
        let now = self.clock.now();
        let owners = lock(&self.state).owners_at(now);
        let pid_of = |wanted: &dyn Fn(&Endpoint) -> bool| {
            owners.iter().find(|owner| wanted(&owner.endpoint)).map(|owner| owner.pid)
        };
        // The flow itself; else the socket bound to its local address and
        // port; else a socket bound to that port on every local address.
        let same_socket = |owned: &Endpoint| {
            owned.protocol == endpoint.protocol
                && owned.remote.is_none()
                && owned.local_port == endpoint.local_port
        };
        let owner = pid_of(&|owned| owned == endpoint)
            .or_else(|| {
                pid_of(&|owned| same_socket(owned) && owned.local_addr == endpoint.local_addr)
            })
            .or_else(|| {
                pid_of(&|owned| {
                    same_socket(owned)
                        && owned.local_addr.is_unspecified()
                        && owned.local_addr.is_ipv4() == endpoint.local_addr.is_ipv4()
                })
            });
        Ok(owner)
    }

    fn identify(&self, pid: u32) -> Result<Option<ProcessInfo>, BackendError> {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        let running = state
            .processes
            .iter()
            .filter(|process| process.info.key.pid == pid && process.runs_at(now))
            .max_by_key(|process| process.started_at);
        let Some(process) = running else { return Ok(None) };
        let info = process.info.clone();
        let exited_at = process.exited_at;

        // From now on the source watches the process and reports its exit.
        if !state.watched.contains(&info.key) {
            state.watched.push(info.key);
            if let Some(at) = exited_at
                && !state.shut_down
            {
                state.script.insert(at, ProcessEvent::Exited { at, process: info.key });
            }
        }
        Ok(Some(info))
    }

    fn shutdown(&self) -> Result<(), BackendError> {
        let now = self.clock.now();
        let mut state = lock(&self.state);
        if !state.shut_down {
            state.shut_down = true;
            // Events that have not happened yet are no longer read. Those
            // that have stay, however late they are delivered. An event
            // that is already due has happened, even if the script stamps
            // it with a later time.
            state.script.retain(|deliver_at, event| deliver_at <= now || event.at() <= now);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use badwire_core::{Endpoint, Nanos, ProcessInfo, ProcessKey};

    use super::{SimProcess, SimProcessEvent, SimProcessSource};
    use crate::sim::VirtualClock;
    use crate::{
        EndpointEvent, EndpointEventKind, EndpointOwner, ProcessEvent, ProcessSource, Recv,
    };

    const TCP: u8 = 6;
    const UDP: u8 = 17;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn endpoint(protocol: u8, local: &str, remote: Option<&str>) -> Endpoint {
        let local = addr(local);
        let remote = remote.map(addr).map(|remote| (remote.ip(), remote.port()));
        Endpoint { protocol, local_addr: local.ip(), local_port: local.port(), remote }
    }

    fn event(at: u64, kind: EndpointEventKind, pid: u32, endpoint: Endpoint) -> ProcessEvent {
        ProcessEvent::Endpoint(EndpointEvent { at: Nanos::new(at), kind, pid, endpoint })
    }

    fn process(pid: u32, created: u64, path: &str) -> ProcessInfo {
        ProcessInfo {
            key: ProcessKey { pid, created },
            path: Some(path.to_owned()),
            cmdline: Some(format!("{path} --tag test")),
            parent: None,
            user: None,
            session: Some(1),
            package: None,
            services: Vec::new(),
        }
    }

    fn drain(source: &SimProcessSource) -> Vec<ProcessEvent> {
        let mut events = Vec::new();
        source.recv(&mut events).unwrap();
        events
    }

    #[test]
    fn an_empty_source_is_idle_and_knows_nothing() {
        let source = SimProcessSource::new(VirtualClock::new());
        let mut events = Vec::new();
        let mut owners = Vec::new();
        assert_eq!(source.recv(&mut events), Ok(Recv::Idle));
        assert_eq!(source.next_delivery(), None);
        source.snapshot(&mut owners).unwrap();
        assert!(owners.is_empty());
        assert_eq!(source.owner_of(&endpoint(TCP, "10.0.0.1:80", None)), Ok(None));
        assert_eq!(source.identify(4), Ok(None));
    }

    #[test]
    fn events_are_delivered_by_time_and_appended() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let socket = endpoint(TCP, "10.0.0.1:50000", None);
        let flow = endpoint(TCP, "10.0.0.1:50000", Some("203.0.113.7:443"));
        let bind = event(100, EndpointEventKind::Bind, 7, socket);
        let connect = event(200, EndpointEventKind::Connect, 7, flow);
        let established = event(200, EndpointEventKind::FlowEstablished, 7, flow);
        // Scripted out of order; the two at 200 keep their script order.
        source.push(SimProcessEvent::new(connect));
        source.push(SimProcessEvent::new(bind));
        source.push(SimProcessEvent::new(established));
        assert_eq!(source.pending(), 3);
        assert_eq!(source.next_delivery(), Some(Nanos::new(100)));

        let mut events = vec![bind];
        clock.advance_to(Nanos::new(150));
        assert_eq!(source.recv(&mut events), Ok(Recv::Ready(1)));
        assert_eq!(events, [bind, bind], "events are appended to what is there");
        assert_eq!(source.recv(&mut events), Ok(Recv::Idle));

        clock.advance_to(Nanos::new(200));
        assert_eq!(drain(&source), [connect, established]);
        assert_eq!(source.next_delivery(), None);
    }

    #[test]
    fn a_late_event_is_already_in_the_owner_tables() {
        // The race of section 12: the packet reaches user mode before the
        // socket event that explains it.
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let flow = endpoint(UDP, "10.0.0.1:5000", Some("10.0.0.2:53"));
        let connect = event(100, EndpointEventKind::Connect, 31, flow);
        source.push(SimProcessEvent::new(connect).delivered_at(Nanos::new(900)));

        clock.advance_to(Nanos::new(99));
        assert_eq!(source.owner_of(&flow), Ok(None), "it has not happened yet");

        clock.advance_to(Nanos::new(500));
        assert!(drain(&source).is_empty(), "the event is still on its way");
        assert_eq!(source.owner_of(&flow), Ok(Some(31)), "but the system knows the owner");

        clock.advance_to(Nanos::new(900));
        assert_eq!(drain(&source), [connect]);
    }

    #[test]
    fn the_owner_tables_follow_opens_and_closes() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let old = EndpointOwner { endpoint: endpoint(TCP, "10.0.0.1:3389", None), pid: 900 };
        source.add_existing(old);
        let socket = endpoint(TCP, "10.0.0.1:50000", None);
        let flow = endpoint(TCP, "10.0.0.1:50000", Some("203.0.113.7:443"));
        source.push(SimProcessEvent::new(event(10, EndpointEventKind::Bind, 7, socket)));
        source.push(SimProcessEvent::new(event(20, EndpointEventKind::Connect, 7, flow)));
        source.push(SimProcessEvent::new(event(30, EndpointEventKind::FlowDeleted, 7, flow)));
        source.push(SimProcessEvent::new(event(40, EndpointEventKind::Close, 7, socket)));

        let snapshot_at = |time: u64| {
            clock.advance_to(Nanos::new(time));
            let mut owners = Vec::new();
            source.snapshot(&mut owners).unwrap();
            owners
        };
        let socket_owner = EndpointOwner { endpoint: socket, pid: 7 };
        let flow_owner = EndpointOwner { endpoint: flow, pid: 7 };
        assert_eq!(snapshot_at(0), [old], "flows older than the script are in the snapshot");
        assert_eq!(snapshot_at(10), [old, socket_owner]);
        assert_eq!(snapshot_at(20), [old, socket_owner, flow_owner]);
        assert_eq!(snapshot_at(30), [old, socket_owner]);
        assert_eq!(snapshot_at(40), [old]);
    }

    #[test]
    fn an_endpoint_that_changes_hands_has_one_owner() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let socket = endpoint(UDP, "10.0.0.1:5000", None);
        source.push(SimProcessEvent::new(event(10, EndpointEventKind::Bind, 1, socket)));
        source.push(SimProcessEvent::new(event(20, EndpointEventKind::Close, 1, socket)));
        source.push(SimProcessEvent::new(event(30, EndpointEventKind::Bind, 2, socket)));

        clock.advance_to(Nanos::new(15));
        assert_eq!(source.owner_of(&socket), Ok(Some(1)));
        clock.advance_to(Nanos::new(25));
        assert_eq!(source.owner_of(&socket), Ok(None));
        clock.advance_to(Nanos::new(35));
        assert_eq!(source.owner_of(&socket), Ok(Some(2)));
    }

    #[test]
    fn owner_of_falls_back_from_the_flow_to_the_socket() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let flow = endpoint(TCP, "10.0.0.1:8080", Some("10.0.0.9:40000"));
        let exact = endpoint(TCP, "10.0.0.1:8080", None);
        let any_v4 = endpoint(TCP, "0.0.0.0:8080", None);
        let any_v6 = endpoint(TCP, "[::]:8080", None);
        let other_protocol = endpoint(UDP, "10.0.0.1:8080", None);

        // Only a socket of another protocol and one of another address
        // family: no owner.
        source.add_existing(EndpointOwner { endpoint: other_protocol, pid: 1 });
        source.add_existing(EndpointOwner { endpoint: any_v6, pid: 2 });
        assert_eq!(source.owner_of(&flow), Ok(None));

        // A listener on every IPv4 address owns it.
        source.add_existing(EndpointOwner { endpoint: any_v4, pid: 3 });
        assert_eq!(source.owner_of(&flow), Ok(Some(3)));

        // A socket bound to the exact local address wins over that.
        source.add_existing(EndpointOwner { endpoint: exact, pid: 4 });
        assert_eq!(source.owner_of(&flow), Ok(Some(4)));

        // And the flow's own entry wins over both.
        source.push(SimProcessEvent::new(event(0, EndpointEventKind::Accept, 5, flow)));
        assert_eq!(source.owner_of(&flow), Ok(Some(5)));

        // A flow to another peer on the same socket is not this flow.
        let sibling = endpoint(TCP, "10.0.0.1:8080", Some("10.0.0.9:40001"));
        assert_eq!(source.owner_of(&sibling), Ok(Some(4)));
    }

    #[test]
    fn identify_follows_the_process_table_and_pid_reuse() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let first = process(800, 1, "C:\\first.exe");
        let second = process(800, 2, "C:\\second.exe");
        source.add_process(SimProcess {
            info: first.clone(),
            started_at: Nanos::new(100),
            exited_at: Some(Nanos::new(200)),
        });
        source.add_process(SimProcess {
            info: second.clone(),
            started_at: Nanos::new(300),
            exited_at: None,
        });

        let identify_at = |time: u64| {
            clock.advance_to(Nanos::new(time));
            source.identify(800).unwrap()
        };
        assert_eq!(identify_at(50), None, "not started yet");
        assert_eq!(identify_at(100), Some(first.clone()));
        assert_eq!(identify_at(199), Some(first));
        assert_eq!(identify_at(200), None, "exited: process exit during classification");
        assert_eq!(identify_at(300), Some(second), "the PID now names another process");
        assert_eq!(source.identify(801), Ok(None));
    }

    #[test]
    fn the_exit_of_an_identified_process_is_delivered_as_an_event() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let info = process(55, 9, "/usr/bin/probe");
        source.add_process(SimProcess {
            info: info.clone(),
            started_at: Nanos::ZERO,
            exited_at: Some(Nanos::new(700)),
        });
        assert_eq!(source.next_delivery(), None, "nobody asked about the process yet");

        // Asking twice must not report the exit twice.
        assert_eq!(source.identify(55), Ok(Some(info.clone())));
        assert_eq!(source.identify(55), Ok(Some(info.clone())));
        assert_eq!(source.pending(), 1);
        assert_eq!(source.next_delivery(), Some(Nanos::new(700)));

        clock.advance_to(Nanos::new(700));
        let exited = ProcessEvent::Exited { at: Nanos::new(700), process: info.key };
        assert_eq!(drain(&source), [exited]);
        assert_eq!(exited.at(), Nanos::new(700));
    }

    #[test]
    fn the_exit_of_a_process_nobody_identified_is_not_reported() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        source.add_process(SimProcess {
            info: process(56, 1, "C:\\quiet.exe"),
            started_at: Nanos::ZERO,
            exited_at: Some(Nanos::new(100)),
        });

        clock.advance_to(Nanos::new(500));
        assert!(drain(&source).is_empty());
        assert_eq!(source.identify(56), Ok(None), "too late: it has exited");
        assert_eq!(source.next_delivery(), None);
    }

    #[test]
    fn shutdown_keeps_an_event_that_happened_before_it_and_is_delivered_after() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let socket = endpoint(UDP, "10.0.0.1:5000", None);
        let happened = event(10, EndpointEventKind::Bind, 1, socket);
        source.push(SimProcessEvent::new(happened).delivered_at(Nanos::new(90)));

        clock.advance_to(Nanos::new(50));
        source.shutdown().unwrap();
        assert_eq!(source.pending(), 1);
        let mut events = Vec::new();
        assert_eq!(source.recv(&mut events), Ok(Recv::Idle));

        clock.advance_to(Nanos::new(90));
        assert_eq!(drain(&source), [happened]);
        assert_eq!(source.recv(&mut events), Ok(Recv::Closed));
    }

    #[test]
    fn shutdown_keeps_a_due_event_stamped_with_a_later_time() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let socket = endpoint(UDP, "10.0.0.1:5000", None);
        let due = event(90, EndpointEventKind::Bind, 1, socket);
        let not_due = event(90, EndpointEventKind::Close, 1, socket);
        source.push(SimProcessEvent::new(due).delivered_at(Nanos::new(40)));
        source.push(SimProcessEvent::new(not_due).delivered_at(Nanos::new(60)));

        clock.advance_to(Nanos::new(50));
        source.shutdown().unwrap();
        assert_eq!(source.pending(), 1);
        assert_eq!(drain(&source), [due]);
        let mut events = Vec::new();
        assert_eq!(source.recv(&mut events), Ok(Recv::Closed));
    }

    #[test]
    fn after_shutdown_the_script_still_feeds_the_queries_only() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        source.shutdown().unwrap();

        // A socket event scripted now is never delivered, but the system
        // still knows the owner.
        let socket = endpoint(TCP, "10.0.0.1:8080", None);
        source.push(SimProcessEvent::new(event(0, EndpointEventKind::Listen, 12, socket)));
        assert_eq!(source.pending(), 0);
        assert_eq!(source.owner_of(&socket), Ok(Some(12)));

        // A process added now can be identified, and its exit is not
        // reported, because the event stream has stopped.
        let info = process(12, 3, "C:\\late.exe");
        source.add_process(SimProcess {
            info: info.clone(),
            started_at: Nanos::ZERO,
            exited_at: Some(Nanos::new(40)),
        });
        assert_eq!(source.identify(12), Ok(Some(info)));
        assert_eq!(source.pending(), 0);
        let mut events = Vec::new();
        assert_eq!(source.recv(&mut events), Ok(Recv::Closed));
    }

    #[test]
    fn shutdown_drains_what_happened_and_then_closes() {
        let clock = VirtualClock::new();
        let source = SimProcessSource::new(clock.clone());
        let socket = endpoint(UDP, "10.0.0.1:5000", None);
        let early = event(10, EndpointEventKind::Bind, 1, socket);
        let late = event(90, EndpointEventKind::Close, 1, socket);
        source.push(SimProcessEvent::new(early));
        source.push(SimProcessEvent::new(late));

        clock.advance_to(Nanos::new(50));
        source.shutdown().unwrap();
        source.shutdown().unwrap();
        assert_eq!(source.pending(), 1, "the close at 90 has not happened and is not read");

        let mut events = Vec::new();
        assert_eq!(source.recv(&mut events), Ok(Recv::Ready(1)));
        assert_eq!(events, [early]);
        assert_eq!(source.recv(&mut events), Ok(Recv::Closed));

        // The queries keep working, and still follow the system.
        assert_eq!(source.owner_of(&socket), Ok(Some(1)));
        clock.advance_to(Nanos::new(90));
        assert_eq!(source.owner_of(&socket), Ok(None));
    }

    #[test]
    fn the_source_is_shared_between_threads() {
        fn assert_source<T: ProcessSource + 'static>() {}
        assert_source::<SimProcessSource>();
    }
}
