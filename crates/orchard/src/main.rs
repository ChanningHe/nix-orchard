mod auto_refresh;
mod capture;
mod ch;
mod cli;
mod config;
mod daemon;
mod external_builder;
mod fetch;
mod json;
mod nar;
mod prewarm;
mod provision;
mod rpc;
mod storage;
mod store_image;
mod store_install;
mod stream;
mod sys;
mod vmm;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = cli::run(args);
    std::process::exit(code);
}
