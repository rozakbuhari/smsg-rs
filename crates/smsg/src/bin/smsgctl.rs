use anyhow::Result;
use clap::Parser;
use smsg::ctl::{SmsgctlCli, run_ctl};

#[tokio::main]
async fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = SmsgctlCli::parse();
    run_ctl(cli.args).await
}
