# Findings

Results of investigations that the specification depends on. Each file states
what was tested or read, the evidence, and the conclusion.

Milestone M0 adds:

- `driver-policy.md`: whether an official WinDivert driver loads under the
  Windows Driver Policy (task M0-01, tests T-DRV-1 and T-DRV-2).
- `capture-backend-options.md`: fallbacks if it does not (task M0-02).
- `interface-questions.md`: open questions about the core interfaces (task M0-06).
- `vm-harness.md`: decisions and open questions of the Hyper-V harness (task M0-08).
- `hosted-ci-driver.md`: whether a hosted CI runner can load the driver (task M0-10).
- `m0-exit-report.md`: the M0 exit review (task M0-11).

Other findings:

- `probe-port-sharing.md`: when `badwire-probe echo` with port 0 can share a
  port with another program, and why `SO_EXCLUSIVEADDRUSE` does not prevent it.
