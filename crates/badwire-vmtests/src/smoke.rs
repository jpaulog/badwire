// SPDX-License-Identifier: MIT OR Apache-2.0
//! T-SMOKE-1, the part inside the VM: `badwire-probe` over loopback, with no driver.
//!
//! An echo server serves a `tcp` run and ten `connect` attempts; a UDP receiver and sender
//! exchange 1,000 packets. Every server binds 127.0.0.1 with port 0 and announces its address
//! on stderr, every process writes its stdout and stderr to files in the test's folder, and
//! every wait has a deadline. The part across the internal switch runs from the host, in the
//! harness (`cargo xtask vm-test`).

use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::checks::{self, CheckError};
use crate::report::{TestReport, TestResult};

/// The catalog ID of the test.
pub const ID: &str = "T-SMOKE-1";

/// Connection attempts of the `connect` run.
pub const CONNECT_ATTEMPTS: u64 = 10;

/// Packets of the UDP run.
const UDP_PACKETS: u64 = 1000;

/// The highest one-way delay, at the 99th percentile, that loopback may show. Loopback takes
/// microseconds; this only catches a broken clock or a stalled machine.
const MAX_LOOPBACK_DELAY_MS: f64 = 100.0;

/// How long the echo server serves. It must outlast the `tcp` and `connect` runs.
const ECHO_SECONDS: u64 = 15;

/// How long a server may take to announce its address.
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a client run may take.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs the loopback part of T-SMOKE-1 with the probe at `probe`, writing its files to
/// `out/T-SMOKE-1/`.
pub fn loopback(probe: &Path, out: &Path) -> TestReport {
    let started = Instant::now();
    let mut runner = Runner { probe, dir: out.join(ID), artefacts: Vec::new() };
    let (result, message) = match fs::create_dir_all(&runner.dir) {
        Err(error) => {
            (TestResult::Error, format!("could not create {}: {error}", runner.dir.display()))
        }
        Ok(()) => match runner.run() {
            Ok(summary) => (TestResult::Passed, summary),
            Err(CheckError::Failed(message)) => (TestResult::Failed, message),
            Err(CheckError::Malformed(message)) => (TestResult::Error, message),
        },
    };
    TestReport {
        id: ID.to_owned(),
        result,
        duration_s: started.elapsed().as_secs_f64(),
        message: Some(format!("loopback: {message}")),
        artefacts: runner.artefacts,
    }
}

/// Starts probe processes for one test and keeps the list of files they wrote.
struct Runner<'a> {
    probe: &'a Path,
    dir: PathBuf,
    artefacts: Vec<String>,
}

/// A probe process that is killed when dropped, so an early return leaves nothing running.
struct Running {
    child: Option<Child>,
    name: String,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Running {
    /// Waits up to `timeout` for the process to exit, then returns its stdout. A process that
    /// does not exit in time is killed and reported.
    fn finish(mut self, timeout: Duration) -> Result<String, CheckError> {
        let Some(mut child) = self.child.take() else {
            return Err(CheckError::Malformed(format!("{}: already finished", self.name)));
        };
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CheckError::Malformed(format!(
                        "{}: no result within {} s; it was killed",
                        self.name,
                        timeout.as_secs()
                    )));
                }
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(error) => {
                    let _ = child.kill();
                    return Err(CheckError::Malformed(format!("{}: {error}", self.name)));
                }
            }
        };
        let stdout = fs::read_to_string(&self.stdout).unwrap_or_default();
        if !status.success() {
            let stderr = fs::read_to_string(&self.stderr).unwrap_or_default();
            let last = stderr.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("");
            return Err(CheckError::Malformed(format!(
                "{} exited with {status}: {}",
                self.name,
                last.trim()
            )));
        }
        Ok(stdout)
    }

    /// Waits until the process announces `listening on ADDR` on stderr.
    fn address(&mut self) -> Result<SocketAddr, CheckError> {
        let deadline = Instant::now() + ANNOUNCE_TIMEOUT;
        loop {
            let stderr = fs::read_to_string(&self.stderr).unwrap_or_default();
            if let Some(address) = checks::listening_address(&stderr) {
                return Ok(address);
            }
            let exited = match self.child.as_mut().map(Child::try_wait) {
                Some(Ok(None)) => false,
                Some(Ok(Some(_)) | Err(_)) | None => true,
            };
            if exited || Instant::now() >= deadline {
                let why = if exited { "exited" } else { "did not announce its address in time" };
                let last = stderr.lines().rev().find(|line| !line.trim().is_empty()).unwrap_or("");
                return Err(CheckError::Malformed(format!("{} {why}: {}", self.name, last.trim())));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Runner<'_> {
    /// Starts the probe with `args`, its output going to `<name>.json` and `<name>.stderr.txt`.
    fn start(&mut self, name: &str, args: &[String]) -> Result<Running, CheckError> {
        let stdout = self.dir.join(format!("{name}.json"));
        let stderr = self.dir.join(format!("{name}.stderr.txt"));
        let open = |path: &Path| {
            File::create(path).map_err(|error| {
                CheckError::Malformed(format!("could not create {}: {error}", path.display()))
            })
        };
        let (out_file, err_file) = (open(&stdout)?, open(&stderr)?);
        for file in [&stdout, &stderr] {
            if let Some(file) = file.file_name() {
                self.artefacts.push(format!("{ID}/{}", file.to_string_lossy()));
            }
        }
        let child = Command::new(self.probe)
            .arg("--tag")
            .arg(format!("smoke-{name}"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(out_file)
            .stderr(err_file)
            .spawn()
            .map_err(|error| {
                CheckError::Malformed(format!("could not start {}: {error}", self.probe.display()))
            })?;
        Ok(Running { child: Some(child), name: name.to_owned(), stdout, stderr })
    }

    /// The whole loopback part. Returns the summaries of its checks.
    fn run(&mut self) -> Result<String, CheckError> {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let mut echo = self.start(
            "loopback-echo",
            &args(&["echo", "--bind", "127.0.0.1:0", "--duration", &ECHO_SECONDS.to_string()]),
        )?;
        let target = echo.address()?.to_string();

        let tcp =
            self.start("loopback-tcp", &args(&["tcp", "--target", &target, "--duration", "2"]))?;
        let tcp = checks::tcp(&tcp.finish(CLIENT_TIMEOUT)?)?;

        let attempts = CONNECT_ATTEMPTS.to_string();
        let connect = self.start(
            "loopback-connect",
            &args(&[
                "connect",
                "--target",
                &target,
                "--count",
                &attempts,
                "--rate",
                "20",
                "--timeout",
                "2",
            ]),
        )?;
        let connect = checks::connect(&connect.finish(CLIENT_TIMEOUT)?, CONNECT_ATTEMPTS)?;

        let mut receiver = self.start(
            "loopback-udp-recv",
            &args(&[
                "udp",
                "--role",
                "recv",
                "--bind",
                "127.0.0.1:0",
                "--start-timeout",
                "15",
                "--max-duration",
                "60",
            ]),
        )?;
        let udp_target = receiver.address()?.to_string();
        let packets = UDP_PACKETS.to_string();
        let sender = self.start(
            "loopback-udp-send",
            &args(&[
                "udp",
                "--role",
                "send",
                "--target",
                &udp_target,
                "--count",
                &packets,
                "--rate",
                "1000",
            ]),
        )?;
        // Like every other run, the sender's document is checked, not only its exit code.
        checks::udp_sender(&sender.finish(CLIENT_TIMEOUT)?, UDP_PACKETS)?;
        let udp = checks::udp_receiver(
            &receiver.finish(CLIENT_TIMEOUT)?,
            UDP_PACKETS,
            MAX_LOOPBACK_DELAY_MS,
        )?;

        // The echo server writes its report when its time is up.
        let served = echo.finish(Duration::from_secs(ECHO_SECONDS) + CLIENT_TIMEOUT)?;
        let echo = checks::echo(&served, CONNECT_ATTEMPTS + 1)?;
        Ok(format!("{tcp}; {connect}; {udp}; {echo}"))
    }
}
