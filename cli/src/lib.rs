//! gmcli CLI library — shared types and logic for the CLI binary and tests.

pub mod auth;
pub mod bedrock_bindings;
pub mod btcli;
pub mod chain;
pub mod client;
pub mod cloud_policy;
pub mod compose_hash;
pub mod config;
pub mod dependency;
pub mod deploy;
pub mod earnings;
pub mod env_rules;
pub mod envoy_render;
#[cfg(hippius_preview)]
pub mod hippius;
#[cfg(hippius_preview)]
pub mod hippius_package;
#[cfg(hippius_preview)]
pub mod hippius_start;
#[cfg(hippius_preview)]
pub mod hosting;
pub mod image;
pub mod image_version;
pub mod network;
pub mod node_secret;
pub mod notifications;
pub mod phala;
pub mod pricing;
pub mod register_hotkey;
pub mod slots;
pub mod start_env;
pub mod table;
pub mod terms;
pub mod types;
pub mod wizard;
pub mod workers;
