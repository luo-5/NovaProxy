#[cfg(feature = "gui")]
pub mod commands;
pub mod core;
pub mod generator;
pub mod model;
pub mod monitor;
pub mod parser;
pub mod storage;
pub mod system;

#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "gui")]
mod gui;
pub mod service;
#[cfg(feature = "gui")]
pub use gui::*;

#[cfg(test)]
#[path = "../tests/support/http_request.rs"]
mod http_request;
#[cfg(test)]
mod test_support;
