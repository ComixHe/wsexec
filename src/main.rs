use wsexec::run;

fn main() {
    if let Err(err) = run() {
        eprintln!("wsexec Error: {err}");
        std::process::exit(1);
    }
}
