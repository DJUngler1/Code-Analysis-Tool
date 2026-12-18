use std::process::Command;
fn run() {
    let x = std::env::var("X").unwrap();
    Command::new("sh").arg(x).output();
}
