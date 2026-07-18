//! Reusable packet capture, flow accounting, persistence, and enrichment core.
//!
//! The terminal interface is deliberately kept outside this library so a future
//! desktop UI can consume the same events and flow model.

#![forbid(unsafe_code)]

pub mod capture;
pub mod enrichment;
pub mod flow;
pub mod model;
pub mod packet;
pub mod persistence;
