// SPDX-License-Identifier: MIT OR Apache-2.0
//! The WinDivert binding, the capture and send loops, the process tracker and
//! the high-resolution timer.
//!
//! This is the only crate in the workspace that may contain `unsafe` code,
//! and every `unsafe` block needs a `SAFETY` comment. Its implementation is
//! Windows only; on other platforms it builds as an empty library so that the
//! workspace compiles everywhere. See sections 3 and 5 of the specification.

#![deny(unsafe_op_in_unsafe_fn)]
