#[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
use std::time::{Duration, Instant};

use bitcoin::{
    VarInt,
    bip152::{BlockTransactionsRequest, HeaderAndShortIds},
    block::Header as BitcoinHeader,
    consensus::{Decodable, encode},
    hashes::Hash,
    p2p::{
        message::NetworkMessage, message_blockdata::Inventory, message_compact_blocks::SendCmpct,
    },
};
use fuzzamoto::{
    connections::Transport,
    fuzzamoto_main,
    oracles::{CrashOracle, Oracle, OracleResult},
    scenarios::{
        Scenario, ScenarioInput, ScenarioResult,
        generic::{GenericScenario, MAX_LOW_WORK_FORK_HEIGHT, SETUP_CHAIN_HEIGHT},
    },
    targets::{
        BitcoinCoreTarget, ConnectableTarget, GenerateToAddress, HasBlockChainInterface, Target,
    },
};

#[cfg(feature = "bedrock")]
use fuzzamoto_bedrock_sys::{bedrock_dump_file_to_host, bedrock_println};
#[cfg(feature = "nyx")]
use fuzzamoto_nyx_sys::{nyx_dump_file_to_host, nyx_println};
use io::Cursor;
#[cfg(any(feature = "nyx", feature = "bedrock"))]
use std::ffi::CString;

#[cfg(feature = "oracle_inflation")]
use fuzzamoto::oracles::InflationOracle;

#[cfg(feature = "oracle_blocktemplate")]
use fuzzamoto::oracles::BlockTemplateOracle;

#[cfg(feature = "oracle_netsplit")]
use fuzzamoto::oracles::{NetSplitContext, NetSplitOracle};

#[cfg(feature = "oracle_consensus")]
use fuzzamoto::oracles::{ConsensusContext, ConsensusOracle};

use fuzzamoto_ir::{
    BlockAnnouncement, CompactBlockAnnouncement, ProbeResult, ProbeResults, Program,
    ProgramContext, RecentBlock,
    compiler::{CompiledAction, CompiledMetadata, CompiledProgram, Compiler},
};

// Transport type alias based on feature flag
#[cfg(not(feature = "v2transport"))]
type ScenarioTransport = fuzzamoto::connections::V1Transport;
#[cfg(feature = "v2transport")]
type ScenarioTransport = fuzzamoto::connections::V2Transport;

const COINBASE_MATURITY_HEIGHT_LIMIT: u32 = 100;
const LATE_BLOCK_HEIGHT_LIMIT: u32 = SETUP_CHAIN_HEIGHT - 10;
/// Only every n-th low-work header is put in the context, since the exact fork point matters little
const LOW_WORK_HEADER_STRIDE: u32 = 10;
/// Start of a `headers` message with `MAX_HEADERS_RESULTS` (2000) headers: the compact size of the
/// header count. Only such messages can start a low-work headers sync.
const FULL_HEADERS_MESSAGE_PREFIX: [u8; 3] = [0xfd, 0xd0, 0x07];
const COINBASE_VALUE: u64 = 25 * 100_000_000;
// OP_TRUE script pubkey: 0x0 0x20 sha256(OP_TRUE)
const OP_TRUE_SCRIPT_PUBKEY: [u8; 34] = [
    0u8, 32, 74, 232, 21, 114, 240, 110, 27, 136, 253, 92, 237, 122, 26, 0, 9, 69, 67, 46, 131,
    225, 85, 30, 111, 114, 30, 233, 192, 11, 140, 195, 50, 96,
];

/// Messages the scenario records and feeds through the probe: `getblocktxn` requests, `cmpctblock`
/// announcements, and the `headers`/`inv` block announcements that drive the BIP152 fetch path.
const RECORDED_COMMANDS: [&str; 4] = ["getblocktxn", "cmpctblock", "headers", "inv"];

/// `IrScenario` is a scenario with the same context as `GenericScenario` but it operates on
/// `fuzzamoto_ir::CompiledProgram`s as input.
struct IrScenario<TX: Transport, T: Target<TX> + ConnectableTarget> {
    inner: GenericScenario<TX, T>,
    recording_received_messages: bool,
    probe_results: ProbeResults,
    #[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
    second: T,
    futurest: u64,
    /// Current mocktime of the target(s)
    time: u64,
}

/// Send a line to the fuzzer, whichever backend is in use.
///
/// The fuzzer reads probe results back out of this stream, so it is part of the
/// harness ABI rather than mere logging.
#[cfg(feature = "nyx")]
pub fn agent_print(bytes: &[u8]) {
    if let Ok(message) = CString::new(bytes) {
        unsafe {
            nyx_println(message.as_ptr(), bytes.len());
        }
    }
}

#[cfg(feature = "bedrock")]
pub fn agent_print(bytes: &[u8]) {
    if let Ok(message) = CString::new(bytes) {
        unsafe {
            bedrock_println(message.as_ptr(), bytes.len());
        }
    }
}

pub struct TestCase {
    program: CompiledProgram,
}

/// Map a received message to the probe results it yields. Block announcements (`headers`/`inv`)
/// can reference several known blocks at once and produce one result per block; every other
/// command produces exactly one result.
fn probe_result_mapper(
    action_index: usize,
    metadata: &CompiledMetadata,
) -> impl Fn((usize, String, Vec<u8>)) -> Vec<ProbeResult> {
    move |(conn, s, bytes): (usize, String, Vec<u8>)| match s.as_str() {
        "headers" | "inv" => block_announcement_results(conn, &s, &bytes, action_index, metadata),
        _ => vec![single_probe_result(conn, &s, bytes, action_index, metadata)],
    }
}

fn single_probe_result(
    conn: usize,
    s: &str,
    mut bytes: Vec<u8>,
    action_index: usize,
    metadata: &CompiledMetadata,
) -> ProbeResult {
    match s {
        "getblocktxn" => {
            let Ok(request) = BlockTransactionsRequest::consensus_decode_from_finite_reader(
                &mut Cursor::new(&mut bytes),
            ) else {
                return ProbeResult::Failure {
                    command: s.to_string(),
                    reason: "getblocktxn: Fail to call consensus_decode_from_finite_reader"
                        .to_string(),
                };
            };

            let Some((_, block_var, _, _)) = metadata.block_variables(&request.block_hash) else {
                return ProbeResult::Failure {
                    command: s.to_string(),
                    reason: "getblocktxn: block hash is not registered in the metadata".to_string(),
                };
            };

            let Some(conn_var) = metadata.connection_map().get(&conn) else {
                return ProbeResult::Failure {
                    command: s.to_string(),
                    reason: "getblocktxn: couldn't find matching connection var".to_string(),
                };
            };

            let get_block_txn = fuzzamoto_ir::GetBlockTxn {
                connection_index: *conn_var,
                triggering_instruction_index: metadata.instruction_indices()[action_index],
                block_variable: block_var,
                tx_indices_variables: request
                    .indexes
                    .iter()
                    .filter_map(|&i| usize::try_from(i).ok())
                    .collect(),
            };

            ProbeResult::GetBlockTxn { get_block_txn }
        }
        "cmpctblock" => {
            let Ok(cmpct) = HeaderAndShortIds::consensus_decode_from_finite_reader(
                &mut Cursor::new(&mut bytes),
            ) else {
                return ProbeResult::Failure {
                    command: s.to_string(),
                    reason: "cmpctblock: Fail to call consensus_decode_from_finite_reader"
                        .to_string(),
                };
            };

            let block_hash = cmpct.header.block_hash();
            let Some((_, block_var, _, _)) = metadata.block_variables(&block_hash) else {
                return ProbeResult::Failure {
                    command: s.to_string(),
                    reason: "cmpctblock: block hash is not registered in the metadata".to_string(),
                };
            };

            let Some(conn_var) = metadata.connection_map().get(&conn) else {
                return ProbeResult::Failure {
                    command: s.to_string(),
                    reason: "cmpctblock: couldn't find matching connection var".to_string(),
                };
            };

            let num_block_txs = cmpct.prefilled_txs.len() + cmpct.short_ids.len();

            // The prefilled `idx` fields are differentially encoded; reconstruct absolute
            // block-level positions (0 = coinbase) so a generator knows which transactions were
            // prefilled vs. only referenced by short id.
            let mut prefilled_indexes = Vec::with_capacity(cmpct.prefilled_txs.len());
            let mut running = 0usize;
            for prefilled in &cmpct.prefilled_txs {
                let abs = running + prefilled.idx as usize;
                prefilled_indexes.push(abs);
                running = abs + 1;
            }

            ProbeResult::CompactBlock {
                announcement: CompactBlockAnnouncement {
                    connection_index: *conn_var,
                    triggering_instruction_index: metadata.instruction_indices()[action_index],
                    block_variable: block_var,
                    num_block_txs,
                    prefilled_indexes,
                },
            }
        }
        _ => unreachable!(
            "Unexpected command; The filter must ensure only supported commands reach this point"
        ),
    }
}

/// Build one [`ProbeResult::BlockAnnounced`] per distinct known block referenced by a `headers` or
/// `inv` message. Returns no results if the message references no blocks at all (e.g. a tx-only
/// `inv`), and a single [`ProbeResult::Failure`] if it couldn't be decoded, only referenced blocks
/// we don't know about, or arrived on an unknown connection.
fn block_announcement_results(
    conn: usize,
    command: &str,
    bytes: &[u8],
    action_index: usize,
    metadata: &CompiledMetadata,
) -> Vec<ProbeResult> {
    let failure = |reason: String| {
        vec![ProbeResult::Failure {
            command: command.to_string(),
            reason,
        }]
    };

    let mut block_hashes = Vec::new();
    match command {
        "headers" => {
            let mut cursor = Cursor::new(bytes);
            let Ok(count) = VarInt::consensus_decode(&mut cursor) else {
                return failure("headers: failed to decode header count".to_string());
            };
            for _ in 0..count.0 {
                let Ok(header) = BitcoinHeader::consensus_decode(&mut cursor) else {
                    break;
                };
                // Each header in a `headers` message is followed by a (always 0) txn count VarInt.
                let _ = VarInt::consensus_decode(&mut cursor);
                block_hashes.push(header.block_hash());
            }
        }
        "inv" => {
            let Ok(inventory) =
                Vec::<Inventory>::consensus_decode_from_finite_reader(&mut Cursor::new(bytes))
            else {
                return failure("inv: failed to decode inventory".to_string());
            };
            block_hashes.extend(inventory.iter().filter_map(|item| match item {
                Inventory::Block(hash)
                | Inventory::WitnessBlock(hash)
                | Inventory::CompactBlock(hash) => Some(*hash),
                _ => None,
            }));
        }
        _ => unreachable!("only `headers` and `inv` are block announcements"),
    }

    // Not a block announcement (e.g. a tx-only `inv`, or an empty `headers`): nothing to record.
    if block_hashes.is_empty() {
        return Vec::new();
    }

    let mut block_vars: Vec<usize> = Vec::new();
    for hash in &block_hashes {
        if let Some((_, block_var, _, _)) = metadata.block_variables(hash)
            && !block_vars.contains(&block_var)
        {
            block_vars.push(block_var);
        }
    }
    if block_vars.is_empty() {
        return failure(format!("{command}: no known block announced"));
    }
    let Some(conn_var) = metadata.connection_map().get(&conn) else {
        return failure(format!("{command}: couldn't find matching connection var"));
    };

    let triggering_instruction_index = metadata.instruction_indices()[action_index];
    block_vars
        .into_iter()
        .map(|block_variable| ProbeResult::BlockAnnounced {
            announcement: BlockAnnouncement {
                connection_index: *conn_var,
                triggering_instruction_index,
                block_variable,
            },
        })
        .collect()
}

impl<'a> ScenarioInput<'a> for TestCase {
    fn decode(bytes: &'a [u8]) -> Result<Self, String> {
        let program = if cfg!(feature = "compile_in_vm") {
            let program: Program = postcard::from_bytes(bytes).map_err(|e| e.to_string())?;
            let mut compiler = Compiler::new();
            compiler.compile(&program).map_err(|e| e.to_string())?
        } else {
            postcard::from_bytes(bytes).map_err(|e| e.to_string())?
        };
        Ok(Self { program })
    }
}

impl<TX, T> IrScenario<TX, T>
where
    TX: Transport,
    T: Target<TX> + ConnectableTarget + HasBlockChainInterface + GenerateToAddress,
{
    /// Build the IR program context
    fn build_program_context(inner: &GenericScenario<TX, T>) -> ProgramContext {
        ProgramContext {
            num_nodes: 1,
            num_connections: inner.connections.len(),
            timestamp: inner.time,
        }
    }

    /// Extract coinbase outputs from mature blocks (height < 100) for use in IR programs
    fn build_txos(inner: &GenericScenario<TX, T>) -> Vec<fuzzamoto_ir::Txo> {
        let mut txos = Vec::new();
        for (block, _height) in inner
            .block_tree
            .values()
            .filter(|(_, height)| *height < COINBASE_MATURITY_HEIGHT_LIMIT)
        {
            let coinbase = block.coinbase().unwrap();
            let mut hash = [0u8; 32];
            hash.copy_from_slice(
                coinbase
                    .compute_txid()
                    .as_raw_hash()
                    .as_byte_array()
                    .as_slice(),
            );

            txos.push(fuzzamoto_ir::Txo {
                outpoint: (hash, 0u32),
                value: COINBASE_VALUE,
                script_pubkey: OP_TRUE_SCRIPT_PUBKEY.to_vec(),
                spending_script_sig: vec![],
                spending_witness: vec![vec![0x51]],
            });
        }
        txos
    }

    /// Extract the headers of the setup blocks at the heights selected by `filter`
    fn build_headers_where(
        inner: &GenericScenario<TX, T>,
        filter: impl Fn(u32) -> bool,
    ) -> Vec<fuzzamoto_ir::Header> {
        inner
            .block_tree
            .values()
            .filter(|(_, height)| filter(*height))
            .map(|(block, height)| fuzzamoto_ir::Header {
                prev: *block.header.prev_blockhash.as_byte_array(),
                merkle_root: *block.header.merkle_root.as_byte_array(),
                nonce: block.header.nonce,
                bits: block.header.bits.to_consensus(),
                time: block.header.time,
                version: block.header.version.to_consensus(),
                height: *height,
            })
            .collect()
    }

    /// Extract block headers from late blocks (the last 10 blocks) for use in IR programs. Forks
    /// from much further below the tip have less work than the node's anti-DoS threshold, so most
    /// headers and blocks built on them would be ignored.
    fn build_headers(inner: &GenericScenario<TX, T>) -> Vec<fuzzamoto_ir::Header> {
        Self::build_headers_where(inner, |height| height > LATE_BLOCK_HEIGHT_LIMIT)
    }

    /// Extract block headers deep enough below the tip that a fork from them sent as one full
    /// `headers` message starts a low-work headers sync
    fn build_low_work_headers(inner: &GenericScenario<TX, T>) -> Vec<fuzzamoto_ir::Header> {
        Self::build_headers_where(inner, |height| {
            height <= MAX_LOW_WORK_FORK_HEIGHT && height % LOW_WORK_HEADER_STRIDE == 0
        })
    }

    /// Dump the full program context either to Nyx host or to a file
    fn dump_context(
        context: ProgramContext,
        txos: Vec<fuzzamoto_ir::Txo>,
        headers: Vec<fuzzamoto_ir::Header>,
        low_work_headers: Vec<fuzzamoto_ir::Header>,
    ) -> Result<(), String> {
        let full_context = postcard::to_allocvec(&fuzzamoto_ir::FullProgramContext {
            context,
            txos,
            headers,
            low_work_headers,
        })
        .map_err(|e| e.to_string())?;

        #[cfg(feature = "nyx")]
        {
            const CONTEXT_FILE_NAME: &str = "ir.context";
            unsafe {
                nyx_dump_file_to_host(
                    CONTEXT_FILE_NAME.as_ptr().cast::<i8>(),
                    CONTEXT_FILE_NAME.len(),
                    full_context.as_ptr(),
                    full_context.len(),
                );
            }
        }

        #[cfg(feature = "bedrock")]
        {
            const CONTEXT_FILE_NAME: &str = "ir.context";
            unsafe {
                bedrock_dump_file_to_host(
                    CONTEXT_FILE_NAME.as_ptr().cast::<i8>(),
                    CONTEXT_FILE_NAME.len(),
                    full_context.as_ptr(),
                    full_context.len(),
                );
            }
        }

        #[cfg(not(any(feature = "nyx", feature = "bedrock")))]
        if let Ok(context_file) = std::env::var("DUMP_CONTEXT") {
            std::fs::write(context_file, &full_context).map_err(|e| e.to_string())?;
        }

        Ok(())
    }

    #[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
    fn create_and_sync_second_target(args: &[String], primary: &T) -> Result<T, String> {
        let mut second = if args.len() > 2 {
            T::from_path(&args[2])?
        } else {
            T::from_path(&args[1])?
        };
        second.connect_to(primary)?;
        Self::sync_nodes(primary, &mut second)?;
        Ok(second)
    }

    #[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
    fn sync_nodes(primary: &T, reference: &mut T) -> Result<(), String> {
        const SYNC_TIMEOUT: Duration = Duration::from_secs(10);
        const POLL_INTERVAL: Duration = Duration::from_millis(10);

        let start = Instant::now();
        let mut synced = false;

        while start.elapsed() < SYNC_TIMEOUT {
            let primary_tip = primary.get_tip_info();
            let reference_tip = reference.get_tip_info();

            if primary_tip.is_some() && primary_tip == reference_tip {
                log::info!("Nodes synced successfully!");
                synced = true;
                break;
            }

            std::thread::sleep(POLL_INTERVAL);
        }

        if !synced {
            return Err("nodes failed to sync".to_string());
        }

        Ok(())
    }

    fn process_actions(&mut self, mut program: CompiledProgram) {
        let message_filter = |(s, _): &(String, Vec<u8>)| RECORDED_COMMANDS.contains(&s.as_str());
        let mut non_probe_action_count = 0;
        for action in program.actions.drain(..) {
            match action {
                CompiledAction::Connect(_node, connection_type) => {
                    let conn_type = match connection_type.as_str() {
                        "inbound" => fuzzamoto::connections::ConnectionType::Inbound,
                        "outbound" => fuzzamoto::connections::ConnectionType::Outbound,
                        _ => continue,
                    };

                    if let Ok(connection) = self.inner.target.connect(conn_type) {
                        self.inner.connections.push(connection);
                    }
                    non_probe_action_count += 1;
                }
                CompiledAction::ConnectAndHandshake {
                    node: _,
                    connection_type,
                    relay,
                    starting_height,
                    wtxidrelay,
                    addrv2,
                    erlay,
                    time,
                    send_compact,
                } => {
                    let conn_type = match connection_type.as_str() {
                        "inbound" => fuzzamoto::connections::ConnectionType::Inbound,
                        "outbound" => fuzzamoto::connections::ConnectionType::Outbound,
                        _ => continue,
                    };

                    #[allow(clippy::cast_possible_wrap)]
                    let handshake_opts = fuzzamoto::connections::HandshakeOpts {
                        time: time as i64,
                        relay,
                        starting_height,
                        wtxidrelay,
                        addrv2,
                        erlay,
                    };

                    if let Ok(mut connection) = self.inner.target.connect(conn_type)
                        && connection.version_handshake(handshake_opts).is_ok()
                    {
                        if let Some(send_compact) = send_compact {
                            let sendcmpct = NetworkMessage::SendCmpct(SendCmpct {
                                version: 2,
                                send_compact,
                            });
                            let _ = connection
                                .send(&("sendcmpct".to_string(), encode::serialize(&sendcmpct)));
                        }

                        self.inner.connections.push(connection);
                    }
                    non_probe_action_count += 1;
                }
                CompiledAction::SendRawMessage(from, command, message) => {
                    if self.inner.connections.is_empty() {
                        return;
                    }

                    let num_connections = self.inner.connections.len();
                    let dst = from % num_connections;

                    // A low-work headers sync aborts the node if the clock is more than two hours
                    // behind the median time past of the header the sync starts from. The node
                    // only accepts headers less than two hours ahead of its clock, so moving the
                    // clock to the latest time it was set to before a full `headers` message
                    // prevents this false positive, while still letting the clock go backwards
                    // elsewhere.
                    let latest_time = self.futurest.max(self.inner.time);
                    if command == "headers"
                        && message.starts_with(&FULL_HEADERS_MESSAGE_PREFIX)
                        && self.time < latest_time
                    {
                        self.set_time(latest_time);
                    }

                    if let Some(connection) = self.inner.connections.get_mut(dst) {
                        if cfg!(feature = "force_send_and_ping") {
                            if let Ok(received) = connection.send_and_recv(
                                &(command, message),
                                self.recording_received_messages,
                            ) {
                                self.probe_results.extend(
                                    received
                                        .into_iter()
                                        .filter(message_filter)
                                        .map(|(s, v)| (dst, s, v))
                                        .flat_map(probe_result_mapper(
                                            non_probe_action_count,
                                            &program.metadata,
                                        )),
                                );
                            }
                        } else {
                            let _ = connection.send(&(command, message));
                        }
                    }
                    non_probe_action_count += 1;
                }
                CompiledAction::Probe => {
                    log::info!("Enable recording for connection");
                    self.recording_received_messages = true;
                }
                CompiledAction::SetTime(time) => {
                    self.set_time(time);
                    non_probe_action_count += 1;
                }
            }
        }
    }

    fn set_time(&mut self, time: u64) {
        let _ = self.inner.target.set_mocktime(time);
        #[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
        let _ = self.second.set_mocktime(time);

        self.time = time;
        self.futurest = std::cmp::max(self.futurest, time);
    }

    fn print_received(&mut self) {
        #[cfg(any(feature = "nyx", feature = "bedrock"))]
        if !self.probe_results.is_empty()
            && let Ok(bytes) = postcard::to_allocvec(&self.probe_results)
        {
            use base64::prelude::{BASE64_STANDARD, Engine};
            agent_print(BASE64_STANDARD.encode(&bytes).as_bytes());
        }
        self.probe_results.clear();
    }

    fn ping_connections(&mut self) {
        for connection in &mut self.inner.connections {
            let _ = connection.ping();
        }
    }

    /// Like `ping_connections`, but records the messages flushed during the ping/pong roundtrip and
    /// feeds them through the probe so asynchronously-queued announcements are captured. Each
    /// captured message is attributed to the last action instruction in the program, so generators
    /// responding to it insert their reply at the end of the program.
    fn recording_drain(&mut self, metadata: &CompiledMetadata) {
        let message_filter = |(s, _): &(String, Vec<u8>)| RECORDED_COMMANDS.contains(&s.as_str());

        // No actions means no instruction to attribute captures to; fall back to a plain ping.
        let num_actions = metadata.instruction_indices().len();
        if num_actions == 0 {
            self.ping_connections();
            return;
        }
        let action_index = num_actions - 1;

        let num_connections = self.inner.connections.len();
        for dst in 0..num_connections {
            if let Some(connection) = self.inner.connections.get_mut(dst) {
                // The message we send is irrelevant; the two pings inside `send_and_recv` force the
                // node's `SendMessages` to run and flush any queued messages into the recording
                // window. We send an extra ping for that purpose.
                let ping = ("ping".to_string(), 0x0u64.to_le_bytes().to_vec());
                if let Ok(received) = connection.send_and_recv(&ping, true) {
                    self.probe_results.extend(
                        received
                            .into_iter()
                            .filter(message_filter)
                            .map(|(s, v)| (dst, s, v))
                            .flat_map(probe_result_mapper(action_index, metadata)),
                    );
                }
            }
        }
    }

    fn evaluate_oracles(&mut self) -> ScenarioResult {
        let crash_oracle = CrashOracle::<TX>::default();
        if let OracleResult::Fail(e) = crash_oracle.evaluate(&mut self.inner.target) {
            return ScenarioResult::Fail(format!("CRASH: CRASH; {e}"));
        }

        #[cfg(feature = "oracle_blocktemplate")]
        {
            let template_oracle = BlockTemplateOracle::<TX>::default();
            if let OracleResult::Fail(e) = template_oracle.evaluate(&mut self.inner.target) {
                return ScenarioResult::Fail(format!("CRASH: BLOCKTEMPLATE; {e}"));
            }
        }

        #[cfg(feature = "oracle_inflation")]
        {
            let inflation_oracle = InflationOracle::<TX>::default();
            if let OracleResult::Fail(e) = inflation_oracle.evaluate(&mut self.inner.target) {
                return ScenarioResult::Fail(format!("CRASH: INFLATION; {e}"));
            }
        }

        #[cfg(feature = "oracle_netsplit")]
        {
            let net_split_oracle = NetSplitOracle::<TX, TX>::default();
            if let OracleResult::Fail(e) = net_split_oracle.evaluate(&mut NetSplitContext {
                primary: &self.inner.target,
                reference: &self.second,
            }) {
                return ScenarioResult::Fail(format!("CRASH: NETSPLIT; {e}"));
            }
        }

        #[cfg(feature = "oracle_consensus")]
        {
            let consensus_oracle = ConsensusOracle::<TX, TX>::default();
            if let OracleResult::Fail(e) = consensus_oracle.evaluate(&mut ConsensusContext {
                primary: &mut self.inner.target,
                reference: &mut self.second,
                // Poll every 10 milliseconds and timeout after 60 seconds. This way hang detection
                // will fĺag consensus bugs as hangs.
                consensus_timeout: Duration::from_secs(60),
                poll_interval: Duration::from_millis(10),
                futurest: self.futurest,
            }) {
                return ScenarioResult::Fail(format!("CRASH: CONSENSUS; {e}"));
            }
        }

        ScenarioResult::Ok
    }
}

const NUM_RECENT_BLOCKS: u64 = 10;

pub fn probe_recent_block_hashes<T: HasBlockChainInterface>(
    target: &T,
    meta: &CompiledMetadata,
) -> Option<ProbeResult> {
    // get current height
    let mut hashes = Vec::new();
    let (mut hash, height) = target.get_tip_info()?;
    for back in 0..NUM_RECENT_BLOCKS {
        let new_height = height - back;
        hashes.push((new_height, hash));
        let block = target.get_block(hash)?;
        hash = block.header.prev_blockhash;
    }

    let mut result = Vec::new();
    for (height, hash) in &hashes {
        if let Some((header, _, _, _)) = meta.block_variables(hash)
            && let Some(inst) = meta.variable_indices().get(header)
        {
            result.push(RecentBlock {
                height: *height,
                defining_block: (header, *inst),
            });
        }
    }
    Some(ProbeResult::RecentBlockes { result })
}

#[cfg(feature = "nyx_log")]
const PRIMARY_LOG: &str = "/tmp/primary.log";
#[cfg(feature = "nyx_log")]
const PRIMARY_LOG_DUMP_NAME: &str = "primary.log";
#[cfg(all(
    feature = "nyx_log",
    any(feature = "oracle_netsplit", feature = "oracle_consensus")
))]
const SECONDARY_LOG: &str = "/tmp/secondary.log";
#[cfg(all(
    feature = "nyx_log",
    any(feature = "oracle_netsplit", feature = "oracle_consensus")
))]
const SECONDARY_LOG_DUMP_NAME: &str = "secondary.log";

#[cfg(feature = "nyx_log")]
fn dump_file_to_host(path: &str, dump_name: &str) {
    if let Ok(data) = std::fs::read(path) {
        unsafe {
            nyx_dump_file_to_host(
                dump_name.as_ptr().cast::<i8>(),
                dump_name.len(),
                data.as_ptr(),
                data.len(),
            );
        }
    }
}

#[cfg(feature = "nyx_log")]
fn dump_log_to_host() {
    dump_file_to_host(PRIMARY_LOG, PRIMARY_LOG_DUMP_NAME);

    #[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
    {
        dump_file_to_host(SECONDARY_LOG, SECONDARY_LOG_DUMP_NAME);
    }
}

impl<TX, T> Scenario<'_, TestCase> for IrScenario<TX, T>
where
    TX: Transport,
    T: Target<TX> + ConnectableTarget + HasBlockChainInterface + GenerateToAddress,
{
    fn new(args: &[String]) -> Result<Self, String> {
        let inner: GenericScenario<TX, T> = GenericScenario::new(args)?;
        let inner_time = inner.time;

        let context = Self::build_program_context(&inner);
        log::info!("IR context: {context:?}");

        let txos = Self::build_txos(&inner);
        let headers = Self::build_headers(&inner);
        let low_work_headers = Self::build_low_work_headers(&inner);
        Self::dump_context(context, txos, headers, low_work_headers)?;

        #[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
        let second = Self::create_and_sync_second_target(args, &inner.target)?;

        let genesis_time = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
            .header
            .time;

        Ok(Self {
            inner,
            recording_received_messages: false,
            probe_results: Vec::new(),
            #[cfg(any(feature = "oracle_netsplit", feature = "oracle_consensus"))]
            second,
            futurest: u64::from(genesis_time),
            time: inner_time,
        })
    }

    fn run(&mut self, testcase: TestCase) -> ScenarioResult {
        let metadata = testcase.program.metadata.clone();
        self.process_actions(testcase.program);

        // Drain each connection with recording enabled when probing so that messages the node
        // queued asynchronously (e.g. an unsolicited high-bandwidth `cmpctblock`, or a `headers`/
        // `inv` block announcement) after the last send on that connection are still observed. When
        // not probing, `recording_received_messages` is false and this is just a plain ping.
        if self.recording_received_messages {
            self.recording_drain(&metadata);
        } else {
            self.ping_connections();
        }

        if self.recording_received_messages
            && let Some(ret) = probe_recent_block_hashes(&self.inner.target, &metadata)
        {
            self.probe_results.push(ret);
        }

        self.print_received();
        let res = self.evaluate_oracles();

        #[cfg(feature = "nyx_log")]
        dump_log_to_host();

        res
    }
}

fuzzamoto_main!(IrScenario::<ScenarioTransport, BitcoinCoreTarget>, TestCase);
