#![allow(dead_code)]

#[path = "../analysis/mod.rs"]
mod analysis;
#[path = "../api/mod.rs"]
mod api;
#[path = "../model/mod.rs"]
mod model;
#[path = "../commands/policy.rs"]
mod policy;
#[path = "../storage/mod.rs"]
mod storage;

fn main() {
    if let Err(error) = api::serve() {
        eprintln!("TraceFact UI server stopped: {error}");
        std::process::exit(1);
    }
}
