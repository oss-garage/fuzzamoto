use fuzzamoto::{
    fuzzamoto_main,
    scenarios::{Scenario, ScenarioInput, ScenarioResult},
    targets::{BitcoinCoreTarget, TargetNode},
};

use arbitrary::{Arbitrary, Unstructured};
use capnp_rpc::{RpcSystem, rpc_twoparty_capnp, twoparty};
use futures::FutureExt;
use tokio::net::UnixStream;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

#[allow(clippy::all, clippy::pedantic)]
pub mod common_capnp {
    include!(concat!(env!("OUT_DIR"), "/common_capnp.rs"));
}

#[allow(clippy::all, clippy::pedantic)]
pub mod echo_capnp {
    include!(concat!(env!("OUT_DIR"), "/echo_capnp.rs"));
}

#[allow(clippy::all, clippy::pedantic)]
pub mod init_capnp {
    include!(concat!(env!("OUT_DIR"), "/init_capnp.rs"));
}

#[allow(clippy::all, clippy::pedantic)]
pub mod mining_capnp {
    include!(concat!(env!("OUT_DIR"), "/mining_capnp.rs"));
}

#[allow(clippy::all, clippy::pedantic)]
pub mod proxy_capnp {
    include!(concat!(env!("OUT_DIR"), "/mp/proxy_capnp.rs"));
}

#[allow(clippy::all, clippy::pedantic)]
pub mod rpc_capnp {
    include!(concat!(env!("OUT_DIR"), "/rpc_capnp.rs"));
}

/// Steps per input that are executed; the rest are ignored. Bounds the run time, since
/// each wait can take up to 50 ms.
const MAX_STEPS: usize = 32;
/// Templates kept at once (created by createNewBlock or waitNext).
const MAX_TEMPLATES: usize = 8;
/// How much longer than its timeout a wait may take. Calls on the same client thread
/// run one after another, so a wait can queue behind up to `MAX_STEPS` 50 ms waits.
const WAIT_SLACK: Duration = Duration::from_millis(2500);
/// How long a call may still be running after it is started (foreground) or joined
/// (background) before the scenario reports a hang.
const CALL_LIMIT: Duration = Duration::from_secs(5);

type Mining = mining_capnp::mining::Client;
type Template = mining_capnp::block_template::Client;
type Thread = proxy_capnp::thread::Client;
type Call = Pin<Box<dyn Future<Output = Outcome>>>;

/// Result of one call, as far as the scenario cares.
enum Outcome {
    Nothing,
    Bool(bool),
    Bytes(Vec<Vec<u8>>),
    I64s(Vec<i64>),
    Tip(Vec<u8>),
    /// getBlockHeader result: the 80-byte header.
    Header(Vec<u8>),
    /// getCoinbaseTx result: its byte fields, and a serialized coinbase built from it.
    Coinbase(Vec<Vec<u8>>, Vec<u8>),
    Template(Template),
    /// A wait took longer than its timeout allows.
    Late(String),
}

fn outcome(result: Result<Outcome, capnp::Error>, what: &str) -> Outcome {
    result.unwrap_or_else(|e| {
        log::info!("{what}: {e}");
        Outcome::Nothing
    })
}

/// Wait timeouts in milliseconds, always bounded. Zero, negative, -inf and NaN are
/// edge cases bitcoin#36940 handles (negative and NaN hit an Assume before it).
#[derive(Arbitrary, Debug, Clone, Copy)]
enum Timeout {
    Zero,
    Negative,
    NegInfinity,
    NaN,
    Millis(u8),
}

impl Timeout {
    fn millis(self) -> f64 {
        match self {
            Timeout::Zero => 0.0,
            Timeout::Negative => -1.0,
            Timeout::NegInfinity => f64::NEG_INFINITY,
            Timeout::NaN => f64::NAN,
            Timeout::Millis(ms) => f64::from(ms % 51),
        }
    }
    fn bound(self) -> Duration {
        match self {
            Timeout::Millis(ms) => Duration::from_millis(u64::from(ms % 51)),
            _ => Duration::ZERO,
        }
    }
}

async fn timed(what: &'static str, timeout: Timeout, call: Call) -> Outcome {
    let start = Instant::now();
    let out = call.await;
    let elapsed = start.elapsed();
    if elapsed > timeout.bound() + WAIT_SLACK {
        return Outcome::Late(format!(
            "{what} with timeout {timeout:?} ({} ms) took {elapsed:?}",
            timeout.millis()
        ));
    }
    out
}

macro_rules! context {
    ($req:expr, $thread:expr) => {{
        let mut context = $req.get().init_context();
        context.set_thread($thread.clone());
        context.set_callback_thread($thread.clone());
    }};
}

// --- Mining calls ---

async fn is_test_chain(mining: Mining, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = mining.is_test_chain_request();
    context!(req, thread);
    Ok(Outcome::Bool(req.send().promise.await?.get()?.get_result()))
}

async fn is_initial_block_download(
    mining: Mining,
    thread: Thread,
) -> Result<Outcome, capnp::Error> {
    let mut req = mining.is_initial_block_download_request();
    context!(req, thread);
    Ok(Outcome::Bool(req.send().promise.await?.get()?.get_result()))
}

async fn get_tip(mining: Mining, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = mining.get_tip_request();
    context!(req, thread);
    let resp = req.send().promise.await?;
    let result = resp.get()?;
    if !result.get_has_result() {
        return Ok(Outcome::Nothing);
    }
    Ok(Outcome::Tip(result.get_result()?.get_hash()?.to_vec()))
}

async fn wait_tip_changed(
    mining: Mining,
    thread: Thread,
    tip: Vec<u8>,
    timeout: Timeout,
) -> Result<Outcome, capnp::Error> {
    let mut req = mining.wait_tip_changed_request();
    context!(req, thread);
    req.get().set_current_tip(&tip);
    req.get().set_timeout(timeout.millis());
    let resp = req.send().promise.await?;
    Ok(Outcome::Tip(resp.get()?.get_result()?.get_hash()?.to_vec()))
}

async fn create_new_block(
    mining: Mining,
    thread: Thread,
    use_mempool: bool,
    block_reserved_weight: Option<u64>,
) -> Result<Outcome, capnp::Error> {
    let mut req = mining.create_new_block_request();
    context!(req, thread);
    {
        let mut options = req.get().init_options();
        options.set_use_mempool(use_mempool);
        if let Some(weight) = block_reserved_weight {
            options.set_block_reserved_weight(weight);
        }
        options.set_coinbase_output_max_additional_sigops(400);
    }
    // cooldown = true waits until IBD ends, which on this regtest chain (no block in the
    // past day) is forever, by design (see createNewBlock in src/node/interfaces.cpp).
    // Only interrupt() ends that wait, and interrupt() waking just one of several waits
    // is a known bug (bitcoin#36097 removes it), so the fuzzer would mostly find that.
    req.get().set_cooldown(false);
    let resp = req.send().promise.await?;
    Ok(Outcome::Template(resp.get()?.get_result()?))
}

async fn check_block(
    mining: Mining,
    thread: Thread,
    block: Vec<u8>,
    check_merkle_root: bool,
    check_pow: bool,
) -> Result<Outcome, capnp::Error> {
    let mut req = mining.check_block_request();
    context!(req, thread);
    req.get().set_block(&block);
    {
        let mut options = req.get().init_options();
        options.set_check_merkle_root(check_merkle_root);
        options.set_check_pow(check_pow);
    }
    Ok(Outcome::Bool(req.send().promise.await?.get()?.get_result()))
}

async fn submit_block(
    mining: Mining,
    thread: Thread,
    block: Vec<u8>,
) -> Result<Outcome, capnp::Error> {
    let mut req = mining.submit_block_request();
    context!(req, thread);
    req.get().set_block(&block);
    Ok(Outcome::Bool(req.send().promise.await?.get()?.get_result()))
}

async fn interrupt(mining: Mining) -> Result<Outcome, capnp::Error> {
    mining.interrupt_request().send().promise.await?;
    Ok(Outcome::Nothing)
}

// --- BlockTemplate calls ---

async fn destroy(template: Template, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = template.destroy_request();
    context!(req, thread);
    req.send().promise.await?;
    Ok(Outcome::Nothing)
}

async fn get_block_header(template: Template, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = template.get_block_header_request();
    context!(req, thread);
    let resp = req.send().promise.await?;
    Ok(Outcome::Header(resp.get()?.get_result()?.to_vec()))
}

async fn get_block(template: Template, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = template.get_block_request();
    context!(req, thread);
    let resp = req.send().promise.await?;
    Ok(Outcome::Bytes(vec![resp.get()?.get_result()?.to_vec()]))
}

async fn get_tx_fees(template: Template, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = template.get_tx_fees_request();
    context!(req, thread);
    let resp = req.send().promise.await?;
    Ok(Outcome::I64s(resp.get()?.get_result()?.iter().collect()))
}

async fn get_tx_sigops(template: Template, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = template.get_tx_sigops_request();
    context!(req, thread);
    let resp = req.send().promise.await?;
    Ok(Outcome::I64s(resp.get()?.get_result()?.iter().collect()))
}

fn compact_size(value: usize, out: &mut Vec<u8>) {
    match value {
        0..=252 => out.push(u8::try_from(value).unwrap()),
        253..=0xffff => {
            out.push(253);
            out.extend(u16::try_from(value).unwrap().to_le_bytes());
        }
        _ => {
            out.push(254);
            out.extend(u32::try_from(value).unwrap().to_le_bytes());
        }
    }
}

/// Serializes a coinbase transaction from getCoinbaseTx's fields, the way a mining
/// client would: one input (null prevout, scriptSig = prefix padded to the 2-byte
/// minimum), an `OP_TRUE` output taking the remaining reward, then the required outputs
/// (already serialized `CTxOuts`, e.g. the witness commitment), and the witness nonce
/// as the input's witness when there is one. submitSolution only writes into the
/// template once its coinbase deserializes, so without this it fails early and the
/// bitcoin#36515 race (submitSolution writing the template while another thread reads
/// it) is unreachable.
fn build_coinbase(
    version: u32,
    sequence: u32,
    script_sig_prefix: &[u8],
    witness: &[u8],
    reward: i64,
    required_outputs: &[Vec<u8>],
    lock_time: u32,
) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend(version.to_le_bytes());
    let segwit = !witness.is_empty();
    if segwit {
        tx.extend([0x00, 0x01]);
    }
    compact_size(1, &mut tx);
    tx.extend([0u8; 32]);
    tx.extend(u32::MAX.to_le_bytes());
    let mut script_sig = script_sig_prefix.to_vec();
    while script_sig.len() < 2 {
        script_sig.push(0x00);
    }
    compact_size(script_sig.len(), &mut tx);
    tx.extend(&script_sig);
    tx.extend(sequence.to_le_bytes());
    compact_size(1 + required_outputs.len(), &mut tx);
    tx.extend(reward.to_le_bytes());
    tx.extend([0x01, 0x51]); // OP_TRUE
    for out in required_outputs {
        tx.extend(out);
    }
    if segwit {
        compact_size(1, &mut tx);
        compact_size(witness.len(), &mut tx);
        tx.extend(witness);
    }
    tx.extend(lock_time.to_le_bytes());
    tx
}

/// getCoinbaseTx returns a `CoinbaseTx` struct: its byte fields go into the byte pool,
/// and a coinbase built from it into the coinbase pool used by submitSolution.
async fn get_coinbase_tx(template: Template, thread: Thread) -> Result<Outcome, capnp::Error> {
    let mut req = template.get_coinbase_tx_request();
    context!(req, thread);
    let resp = req.send().promise.await?;
    let tx = resp.get()?.get_result()?;
    let (prefix, witness) = (
        tx.get_script_sig_prefix()?.to_vec(),
        tx.get_witness()?.to_vec(),
    );
    let mut required = Vec::new();
    for out in tx.get_required_outputs()? {
        required.push(out?.to_vec());
    }
    let coinbase = build_coinbase(
        tx.get_version(),
        tx.get_sequence(),
        &prefix,
        &witness,
        tx.get_block_reward_remaining(),
        &required,
        tx.get_lock_time(),
    );
    let mut parts = vec![prefix, witness];
    parts.extend(required);
    Ok(Outcome::Coinbase(parts, coinbase))
}

async fn get_coinbase_merkle_path(
    template: Template,
    thread: Thread,
) -> Result<Outcome, capnp::Error> {
    let mut req = template.get_coinbase_merkle_path_request();
    context!(req, thread);
    let resp = req.send().promise.await?;
    let mut path = Vec::new();
    for hash in resp.get()?.get_result()? {
        path.push(hash?.to_vec());
    }
    Ok(Outcome::Bytes(path))
}

async fn submit_solution(
    template: Template,
    thread: Thread,
    version: u32,
    timestamp: u32,
    nonce: u32,
    coinbase: Vec<u8>,
) -> Result<Outcome, capnp::Error> {
    let mut req = template.submit_solution_request();
    context!(req, thread);
    req.get().set_version(version);
    req.get().set_timestamp(timestamp);
    req.get().set_nonce(nonce);
    req.get().set_coinbase(&coinbase);
    let accepted = req.send().promise.await?.get()?.get_result();
    if accepted {
        // Counted by native replays to see how many inputs mine a block.
        log::info!("submitSolution: block accepted");
    }
    Ok(Outcome::Bool(accepted))
}

/// submitSolution with any parameter the pool couldn't supply (None) fetched from the
/// same template first, on the same thread: the coinbase via getCoinbaseTx, version
/// and timestamp via getBlockHeader. So the fuzzer only has to line up a template and
/// a submitSolution call to mine a block or reach the bitcoin#36515 race, not also a
/// getCoinbaseTx/getBlockHeader before it.
async fn submit_solution_filled(
    template: Template,
    thread: Thread,
    version: Option<u32>,
    timestamp: Option<u32>,
    nonce: u32,
    coinbase: Option<Vec<u8>>,
) -> Result<Outcome, capnp::Error> {
    let (mut version, mut timestamp) = (version, timestamp);
    if (version.is_none() || timestamp.is_none())
        && let Outcome::Header(header) = get_block_header(template.clone(), thread.clone()).await?
        && header.len() == 80
    {
        version = version.or(Some(u32::from_le_bytes(header[0..4].try_into().unwrap())));
        timestamp = timestamp.or(Some(u32::from_le_bytes(header[68..72].try_into().unwrap())));
    }
    let coinbase = match coinbase {
        Some(coinbase) => coinbase,
        None => match get_coinbase_tx(template.clone(), thread.clone()).await? {
            Outcome::Coinbase(_, tx) => tx,
            _ => return Ok(Outcome::Nothing),
        },
    };
    submit_solution(
        template,
        thread,
        version.unwrap_or(0),
        timestamp.unwrap_or(0),
        nonce,
        coinbase,
    )
    .await
}

async fn wait_next(
    template: Template,
    thread: Thread,
    timeout: Timeout,
    fee_threshold: i64,
) -> Result<Outcome, capnp::Error> {
    let mut req = template.wait_next_request();
    context!(req, thread);
    {
        let mut options = req.get().init_options();
        options.set_timeout(timeout.millis());
        options.set_fee_threshold(fee_threshold);
    }
    let resp = req.send().promise.await?;
    Ok(Outcome::Template(resp.get()?.get_result()?))
}

async fn interrupt_wait(template: Template) -> Result<Outcome, capnp::Error> {
    template.interrupt_wait_request().send().promise.await?;
    Ok(Outcome::Nothing)
}

// --- Input ---

/// createNewBlock's `block_reserved_weight`. Bitcoin Core rejects values outside
/// [2000, 4000000], so a raw u64 almost never gives a template, and every template op
/// would be skipped. Two of three choices give a valid value; Raw keeps the error paths.
#[derive(Arbitrary, Debug, Clone, Copy)]
enum ReservedWeight {
    /// Leave the option unset (schema default, 8000).
    Default,
    /// Mapped into [2000, 4000000].
    Valid(u32),
    /// Any value, usually rejected.
    Raw(u64),
}

impl ReservedWeight {
    fn value(self) -> Option<u64> {
        match self {
            ReservedWeight::Default => None,
            ReservedWeight::Valid(weight) => {
                Some(2000 + u64::from(weight) % (4_000_000 - 2000 + 1))
            }
            ReservedWeight::Raw(weight) => Some(weight),
        }
    }
}

#[derive(Arbitrary, Debug)]
enum ParamSource<T> {
    Fuzzer(T),
    Pool(u16),
}

#[derive(Arbitrary, Debug)]
enum Op {
    IsTestChain,
    IsInitialBlockDownload,
    GetTip,
    WaitTipChanged {
        tip: ParamSource<Vec<u8>>,
        timeout: Timeout,
    },
    CreateNewBlock {
        use_mempool: ParamSource<bool>,
        block_reserved_weight: ReservedWeight,
    },
    CheckBlock {
        block_data: ParamSource<Vec<u8>>,
        check_merkle_root: ParamSource<bool>,
        check_pow: ParamSource<bool>,
    },
    SubmitBlock {
        block_data: ParamSource<Vec<u8>>,
    },
    Interrupt,
    // The ops below act on template `slot % templates.len()` and are skipped when there
    // are no templates.
    Destroy,
    GetBlockHeader,
    GetBlock,
    GetTxFees,
    GetTxSigops,
    GetCoinbaseTx,
    GetCoinbaseMerklePath,
    /// submitSolution as a miner would make it: the template's own version and
    /// timestamp (from its header) and a coinbase built from its getCoinbaseTx fields,
    /// so only the nonce decides whether it's a valid block (regtest proof of work
    /// passes for about half of nonces).
    SubmitSolution {
        nonce: u32,
    },
    /// submitSolution with fuzzer- or pool-chosen version, timestamp and coinbase
    /// bytes, for the deserialization and validation paths. A separate op because with
    /// those choices inside `SubmitSolution`, the fuzzer kept almost only inputs with
    /// random coinbases and timestamps (new parse/validation coverage) and almost none
    /// that mined a block.
    SubmitSolutionRaw {
        version: ParamSource<u32>,
        timestamp: ParamSource<u32>,
        nonce: ParamSource<u32>,
        /// Pool: a coinbase built for some template (possibly another one).
        coinbase: ParamSource<Vec<u8>>,
    },
    WaitNext {
        timeout: Timeout,
        fee_threshold: ParamSource<i64>,
    },
    InterruptWait,
    /// Drop the client's reference to the template (releases the capability, unlike
    /// `destroy()`).
    DropTemplate,
    /// Wait for all background calls.
    Join,
}

impl Op {
    /// Template ops are skipped when there is no template.
    fn needs_template(&self) -> bool {
        matches!(
            self,
            Op::Destroy
                | Op::GetBlockHeader
                | Op::GetBlock
                | Op::GetTxFees
                | Op::GetTxSigops
                | Op::GetCoinbaseTx
                | Op::GetCoinbaseMerklePath
                | Op::SubmitSolution { .. }
                | Op::SubmitSolutionRaw { .. }
                | Op::WaitNext { .. }
                | Op::InterruptWait
                | Op::DropTemplate
        )
    }
}

#[derive(Arbitrary, Debug)]
struct Step {
    op: Op,
    /// Template slot for template ops.
    slot: u8,
    /// Which of the two client threads makes the call.
    thread: bool,
    /// Leave the call running and continue with the next step.
    background: bool,
}

struct TestCase {
    steps: Vec<Step>,
}

/// Parses a hand-written step list from `IPC_MINING_STEPS`, for replaying a known
/// sequence without crafting `arbitrary` bytes, e.g.
/// `IPC_MINING_STEPS=CreateNewBlock,Destroy,GetBlock` or `WaitNext/0@1&,InterruptWait,Join`.
/// Each item is `NAME[/SLOT][@THREAD][&]`: `&` runs it in the background. Parameters
/// take fixed values (10 ms timeouts, default options, pool values otherwise).
fn steps_from_env() -> Option<Result<Vec<Step>, String>> {
    let spec = std::env::var("IPC_MINING_STEPS").ok()?;
    let parse = |item: &str| -> Result<Step, String> {
        let background = item.ends_with('&');
        let item = item.trim_end_matches('&');
        let (item, thread) = match item.split_once('@') {
            Some((rest, thread)) => (rest, thread == "1"),
            None => (item, false),
        };
        let (name, slot) = match item.split_once('/') {
            Some((name, slot)) => (
                name,
                slot.parse::<u8>().map_err(|e| format!("{item}: {e}"))?,
            ),
            None => (item, 0),
        };
        let ten_ms = Timeout::Millis(10);
        let op = match name {
            "IsTestChain" => Op::IsTestChain,
            "IsInitialBlockDownload" => Op::IsInitialBlockDownload,
            "GetTip" => Op::GetTip,
            "WaitTipChanged" => Op::WaitTipChanged {
                tip: ParamSource::Pool(0),
                timeout: ten_ms,
            },
            "CreateNewBlock" => Op::CreateNewBlock {
                use_mempool: ParamSource::Fuzzer(true),
                block_reserved_weight: ReservedWeight::Default,
            },
            "CheckBlock" => Op::CheckBlock {
                block_data: ParamSource::Pool(0),
                check_merkle_root: ParamSource::Fuzzer(true),
                check_pow: ParamSource::Fuzzer(false),
            },
            "SubmitBlock" => Op::SubmitBlock {
                block_data: ParamSource::Pool(0),
            },
            "Interrupt" => Op::Interrupt,
            "Destroy" => Op::Destroy,
            "GetBlockHeader" => Op::GetBlockHeader,
            "GetBlock" => Op::GetBlock,
            "GetTxFees" => Op::GetTxFees,
            "GetTxSigops" => Op::GetTxSigops,
            "GetCoinbaseTx" => Op::GetCoinbaseTx,
            "GetCoinbaseMerklePath" => Op::GetCoinbaseMerklePath,
            "SubmitSolution" => Op::SubmitSolution { nonce: 0 },
            "SubmitSolutionRaw" => Op::SubmitSolutionRaw {
                version: ParamSource::Pool(0),
                timestamp: ParamSource::Pool(1),
                nonce: ParamSource::Pool(0),
                coinbase: ParamSource::Fuzzer(vec![0; 32]),
            },
            "WaitNext" => Op::WaitNext {
                timeout: ten_ms,
                fee_threshold: ParamSource::Fuzzer(i64::MAX),
            },
            "InterruptWait" => Op::InterruptWait,
            "DropTemplate" => Op::DropTemplate,
            "Join" => Op::Join,
            _ => return Err(format!("unknown step {name}")),
        };
        Ok(Step {
            op,
            slot,
            thread,
            background,
        })
    };
    Some(spec.split(',').map(|item| parse(item.trim())).collect())
}

impl ScenarioInput<'_> for TestCase {
    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if let Some(steps) = steps_from_env() {
            return Ok(Self { steps: steps? });
        }
        let mut unstructured = Unstructured::new(bytes);
        let steps = Vec::arbitrary(&mut unstructured).map_err(|e| e.to_string())?;
        Ok(Self { steps })
    }
}

// --- Value pool: results of earlier calls, reusable as parameters ---

#[derive(Default)]
struct Pool {
    bools: Vec<bool>,
    u32s: Vec<u32>,
    i64s: Vec<i64>,
    bytes: Vec<Vec<u8>>,
    hashes: Vec<Vec<u8>>,
    coinbases: Vec<Vec<u8>>,
}

fn pick<T: Clone>(values: &[T], index: u16, default: T) -> T {
    if values.is_empty() {
        default
    } else {
        values[index as usize % values.len()].clone()
    }
}

impl Pool {
    fn bool(&self, param: &ParamSource<bool>) -> bool {
        match param {
            ParamSource::Fuzzer(value) => *value,
            ParamSource::Pool(index) => pick(&self.bools, *index, false),
        }
    }
    fn u32(&self, param: &ParamSource<u32>) -> u32 {
        match param {
            ParamSource::Fuzzer(value) => *value,
            ParamSource::Pool(index) => pick(&self.u32s, *index, 0),
        }
    }
    fn i64(&self, param: &ParamSource<i64>) -> i64 {
        match param {
            ParamSource::Fuzzer(value) => *value,
            ParamSource::Pool(index) => pick(&self.i64s, *index, 0),
        }
    }
    fn bytes(&self, param: &ParamSource<Vec<u8>>) -> Vec<u8> {
        match param {
            ParamSource::Fuzzer(value) => value.clone(),
            ParamSource::Pool(index) => pick(&self.bytes, *index, vec![0; 32]),
        }
    }
    /// submitSolution's coinbase: a pool index picks a built coinbase when there is one.
    /// None when the u32 pool is empty: submitSolution then reads the header itself.
    fn u32_or_fetch(&self, param: &ParamSource<u32>) -> Option<u32> {
        match param {
            ParamSource::Fuzzer(value) => Some(*value),
            ParamSource::Pool(_) if self.u32s.is_empty() => None,
            ParamSource::Pool(index) => Some(pick(&self.u32s, *index, 0)),
        }
    }
    /// `SubmitSolutionRaw`'s coinbase: fuzzer bytes, or a built coinbase from the pool.
    fn coinbase(&self, param: &ParamSource<Vec<u8>>) -> Vec<u8> {
        match param {
            ParamSource::Fuzzer(value) => value.clone(),
            ParamSource::Pool(index) => pick(&self.coinbases, *index, Vec::new()),
        }
    }
    fn hash(&self, param: &ParamSource<Vec<u8>>) -> Vec<u8> {
        match param {
            ParamSource::Fuzzer(value) => value.clone(),
            ParamSource::Pool(index) => pick(&self.hashes, *index, vec![0; 32]),
        }
    }
}

// --- Scenario ---

struct Connection {
    mining: Mining,
    threads: [Thread; 2],
}

async fn connect(socket_path: &str) -> Result<Connection, Box<dyn std::error::Error>> {
    let stream = UnixStream::connect(socket_path).await?;
    let (reader, writer) = stream.into_split();
    let network = twoparty::VatNetwork::new(
        reader.compat(),
        writer.compat_write(),
        rpc_twoparty_capnp::Side::Client,
        capnp::message::ReaderOptions::default(),
    );
    let mut rpc_system = RpcSystem::new(Box::new(network), None);
    let init: init_capnp::init::Client = rpc_system.bootstrap(rpc_twoparty_capnp::Side::Server);
    tokio::task::spawn_local(rpc_system.map(|_| ()));

    let construct = init.construct_request().send().promise.await?;
    let thread_map = construct.get()?.get_thread_map()?;
    let mut threads = Vec::new();
    for name in ["fuzz0", "fuzz1"] {
        let mut req = thread_map.make_thread_request();
        req.get().set_name(name);
        threads.push(req.send().promise.await?.get()?.get_result()?);
    }

    let mut req = init.make_mining_request();
    context!(req, threads[0]);
    let mining = req.send().promise.await?.get()?.get_result()?;
    let threads: [Thread; 2] = threads.try_into().map_err(|_| "two threads")?;
    Ok(Connection { mining, threads })
}

/// `IpcMiningScenario` is a scenario that tests Bitcoin Core's IPC Mining interface
/// (`-ipcbind=unix`, needs a `bitcoin-node` binary).
///
/// Testcases are a list of steps. Each step calls one Mining or `BlockTemplate` method, on
/// one of two client threads, either waiting for the result or leaving it running in the
/// background, so that waits overlap with `destroy()`, `interrupt()` and `submitSolution()`
/// calls from the other thread. Up to `MAX_TEMPLATES` templates are kept; destroyed
/// templates stay in the list, so later calls reach a destroyed template.
///
/// Besides the node crashing, the scenario fails when:
/// - a waitNext or waitTipChanged call takes longer than its timeout plus `WAIT_SLACK`
///   (all timeouts are bounded: 0-50 ms, or 0, negative, -inf or NaN), or
/// - a call is still running `CALL_LIMIT` after it was started or joined.
struct IpcMiningScenario {
    target: BitcoinCoreTarget,
    rt: tokio::runtime::Runtime,
    local: tokio::task::LocalSet,
    conn: Connection,
}

impl IpcMiningScenario {
    /// Builds the call for one step, or None if it needs a template and there is none.
    fn call(&self, step: &Step, pool: &Pool, templates: &[Template]) -> Option<Call> {
        let mining = self.conn.mining.clone();
        let thread = self.conn.threads[usize::from(step.thread)].clone();
        let pick_template = || {
            templates
                .get(step.slot as usize % templates.len().max(1))
                .cloned()
        };
        let call: Call = match &step.op {
            Op::IsTestChain => {
                Box::pin(async move { outcome(is_test_chain(mining, thread).await, "isTestChain") })
            }
            Op::IsInitialBlockDownload => Box::pin(async move {
                outcome(
                    is_initial_block_download(mining, thread).await,
                    "isInitialBlockDownload",
                )
            }),
            Op::GetTip => Box::pin(async move { outcome(get_tip(mining, thread).await, "getTip") }),
            Op::WaitTipChanged { tip, timeout } => {
                let (tip, timeout) = (pool.hash(tip), *timeout);
                Box::pin(timed(
                    "waitTipChanged",
                    timeout,
                    Box::pin(async move {
                        outcome(
                            wait_tip_changed(mining, thread, tip, timeout).await,
                            "waitTipChanged",
                        )
                    }),
                ))
            }
            Op::CreateNewBlock {
                use_mempool,
                block_reserved_weight,
            } => {
                let (use_mempool, weight) = (pool.bool(use_mempool), block_reserved_weight.value());
                Box::pin(async move {
                    outcome(
                        create_new_block(mining, thread, use_mempool, weight).await,
                        "createNewBlock",
                    )
                })
            }
            Op::CheckBlock {
                block_data,
                check_merkle_root,
                check_pow,
            } => {
                let (block, check_merkle_root, check_pow) = (
                    pool.bytes(block_data),
                    pool.bool(check_merkle_root),
                    pool.bool(check_pow),
                );
                Box::pin(async move {
                    outcome(
                        check_block(mining, thread, block, check_merkle_root, check_pow).await,
                        "checkBlock",
                    )
                })
            }
            Op::SubmitBlock { block_data } => {
                let block = pool.bytes(block_data);
                Box::pin(async move {
                    outcome(submit_block(mining, thread, block).await, "submitBlock")
                })
            }
            Op::Interrupt => Box::pin(async move { outcome(interrupt(mining).await, "interrupt") }),
            Op::Destroy => {
                let template = pick_template()?;
                Box::pin(async move { outcome(destroy(template, thread).await, "destroy") })
            }
            Op::GetBlockHeader => {
                let template = pick_template()?;
                Box::pin(async move {
                    outcome(get_block_header(template, thread).await, "getBlockHeader")
                })
            }
            Op::GetBlock => {
                let template = pick_template()?;
                Box::pin(async move { outcome(get_block(template, thread).await, "getBlock") })
            }
            Op::GetTxFees => {
                let template = pick_template()?;
                Box::pin(async move { outcome(get_tx_fees(template, thread).await, "getTxFees") })
            }
            Op::GetTxSigops => {
                let template = pick_template()?;
                Box::pin(
                    async move { outcome(get_tx_sigops(template, thread).await, "getTxSigops") },
                )
            }
            Op::GetCoinbaseTx => {
                let template = pick_template()?;
                Box::pin(async move {
                    outcome(get_coinbase_tx(template, thread).await, "getCoinbaseTx")
                })
            }
            Op::GetCoinbaseMerklePath => {
                let template = pick_template()?;
                Box::pin(async move {
                    outcome(
                        get_coinbase_merkle_path(template, thread).await,
                        "getCoinbaseMerklePath",
                    )
                })
            }
            Op::SubmitSolution { nonce } => {
                let template = pick_template()?;
                let nonce = *nonce;
                Box::pin(async move {
                    outcome(
                        submit_solution_filled(template, thread, None, None, nonce, None).await,
                        "submitSolution",
                    )
                })
            }
            Op::SubmitSolutionRaw {
                version,
                timestamp,
                nonce,
                coinbase,
            } => {
                let template = pick_template()?;
                let (version, timestamp) =
                    (pool.u32_or_fetch(version), pool.u32_or_fetch(timestamp));
                let (nonce, coinbase) = (pool.u32(nonce), Some(pool.coinbase(coinbase)));
                Box::pin(async move {
                    outcome(
                        submit_solution_filled(
                            template, thread, version, timestamp, nonce, coinbase,
                        )
                        .await,
                        "submitSolution",
                    )
                })
            }
            Op::WaitNext {
                timeout,
                fee_threshold,
            } => {
                let template = pick_template()?;
                let (timeout, fee) = (*timeout, pool.i64(fee_threshold));
                Box::pin(timed(
                    "waitNext",
                    timeout,
                    Box::pin(async move {
                        outcome(wait_next(template, thread, timeout, fee).await, "waitNext")
                    }),
                ))
            }
            Op::InterruptWait => {
                let template = pick_template()?;
                Box::pin(async move { outcome(interrupt_wait(template).await, "interruptWait") })
            }
            Op::DropTemplate | Op::Join => return None,
        };
        Some(call)
    }
}

/// Records a call's outcome. Returns an error message if the scenario should fail.
fn record(
    out: Outcome,
    pool: &mut Pool,
    templates: &mut Vec<Template>,
    slot: u8,
) -> Result<(), String> {
    match out {
        Outcome::Nothing => {}
        Outcome::Bool(value) => pool.bools.push(value),
        Outcome::Bytes(values) => pool.bytes.extend(values),
        Outcome::I64s(values) => pool.i64s.extend(values),
        Outcome::Tip(hash) => pool.hashes.push(hash),
        Outcome::Header(header) => {
            // Version and timestamp, so pool-sourced submitSolution parameters can
            // form a valid block (regtest proof of work passes for ~half of nonces).
            if header.len() == 80 {
                pool.u32s
                    .push(u32::from_le_bytes(header[0..4].try_into().unwrap()));
                pool.u32s
                    .push(u32::from_le_bytes(header[68..72].try_into().unwrap()));
            }
            pool.bytes.push(header);
        }
        Outcome::Coinbase(parts, tx) => {
            pool.bytes.extend(parts);
            pool.coinbases.push(tx);
        }
        Outcome::Template(template) => {
            if templates.len() < MAX_TEMPLATES {
                templates.push(template);
            } else {
                templates[slot as usize % MAX_TEMPLATES] = template;
            }
        }
        Outcome::Late(msg) => return Err(msg),
    }
    Ok(())
}

impl Scenario<'_, TestCase> for IpcMiningScenario {
    fn new(args: &[String]) -> Result<Self, String> {
        let target = BitcoinCoreTarget::from_path_with_args(&args[1], &["-ipcbind=unix"])?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let local = tokio::task::LocalSet::new();
        let socket_path = target.node.workdir().join("regtest").join("node.sock");
        let path = socket_path.to_str().ok_or("socket path")?.to_string();
        let conn = local.block_on(&rt, async {
            let mut last_err = String::new();
            for _ in 0..100 {
                if socket_path.exists() {
                    match connect(&path).await {
                        Ok(conn) => return Ok(conn),
                        Err(e) => last_err = e.to_string(),
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(format!(
                "Failed to connect to IPC socket {path}: {last_err}"
            ))
        })?;
        Ok(Self {
            target,
            rt,
            local,
            conn,
        })
    }

    fn run(&mut self, input: TestCase) -> ScenarioResult {
        let this = &*self;
        let result: Result<(), String> = this.local.block_on(&this.rt, async {
            async fn join(
                pending: &mut Vec<(u8, tokio::task::JoinHandle<Outcome>)>,
                pool: &mut Pool,
                templates: &mut Vec<Template>,
            ) -> Result<(), String> {
                for (slot, handle) in pending.drain(..) {
                    match tokio::time::timeout(CALL_LIMIT, handle).await {
                        Err(_) => {
                            return Err(format!(
                                "background call still running {CALL_LIMIT:?} after join"
                            ));
                        }
                        Ok(Err(e)) => return Err(format!("background call panicked: {e}")),
                        Ok(Ok(out)) => record(out, pool, templates, slot)?,
                    }
                }
                Ok(())
            }

            let mut pool = Pool::default();
            let mut templates: Vec<Template> = Vec::new();
            let mut pending: Vec<(u8, tokio::task::JoinHandle<Outcome>)> = Vec::new();

            for step in input.steps.iter().take(MAX_STEPS) {
                log::info!("step: {step:?}");
                // A template from a background createNewBlock/waitNext is only recorded
                // when its call is joined. If this step needs a template and none is
                // recorded yet, join the pending calls first, so the step isn't skipped.
                // Without this, most templates came from background calls that no later
                // step could use.
                if step.op.needs_template() && templates.is_empty() && !pending.is_empty() {
                    join(&mut pending, &mut pool, &mut templates).await?;
                }
                match step.op {
                    Op::Join => {
                        join(&mut pending, &mut pool, &mut templates).await?;
                        continue;
                    }
                    Op::DropTemplate => {
                        if !templates.is_empty() {
                            let index = step.slot as usize % templates.len();
                            templates.remove(index);
                        }
                        continue;
                    }
                    _ => {}
                }
                let Some(call) = this.call(step, &pool, &templates) else {
                    continue;
                };
                if step.background {
                    pending.push((step.slot, tokio::task::spawn_local(call)));
                } else {
                    match tokio::time::timeout(CALL_LIMIT, call).await {
                        Err(_) => {
                            return Err(format!(
                                "{:?} still running after {CALL_LIMIT:?}",
                                step.op
                            ));
                        }
                        Ok(out) => record(out, &mut pool, &mut templates, step.slot)?,
                    }
                }
            }
            join(&mut pending, &mut pool, &mut templates).await
        });

        if let Err(e) = result {
            return ScenarioResult::Fail(e);
        }
        if let Err(e) = self.target.is_alive() {
            return ScenarioResult::Fail(format!("Target is not alive: {e}"));
        }
        ScenarioResult::Ok
    }
}

fuzzamoto_main!(IpcMiningScenario, TestCase);
