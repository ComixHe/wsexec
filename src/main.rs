use anyhow::Result;

mod cli;

#[tokio::main(name = "wsexec", flavor = "local")]
async fn main() -> Result<()> {
    let _cli = cli::parse_args();
    Ok(())
}
