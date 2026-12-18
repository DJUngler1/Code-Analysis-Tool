use std::process::Command;
use std::fs;
use std::io::{self, Read as R};
use crate::db::query;
mod db;

fn handle(name: &str, conn: &rusqlite::Connection) {
    let out = Command::new("sh").arg("-c").arg(name).output();
    let data = fs::read_to_string(name);
    let f = std::fs::File::open(name);
    let mut cmd = Command::new("ls");
    cmd.arg(name);
    let c: rusqlite::Connection = rusqlite::Connection::open("x").unwrap();
    conn.execute(name, []);
    query(name);
    helper(name);
}
fn helper(x: &str) -> String { x.to_string() }
