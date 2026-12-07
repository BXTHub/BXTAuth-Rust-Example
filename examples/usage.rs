// Run from lib/rust/:
//   cargo run --example usage

use bxtauth::BXTAuthApi;
use std::io::{self, Write};

fn main() {
    let mut app = BXTAuthApi::new(
        "your_app_name",
        "your_owner_id",
        "your_app_secret",
        "1.0",
        ""
    );

    match app.init(None) {
        Ok(res) => println!("Initialized! Session: {} ({})", app.sessionid, res["message"]),
        Err(err) => {
            eprintln!("Init failed: {}", err);
            return;
        }
    }

    let mut username = String::new();
    let mut password = String::new();
    print!("Username: ");
    io::stdout().flush().unwrap();
    io::stdin().read_line(&mut username).unwrap();
    print!("Password: ");
    io::stdout().flush().unwrap();
    io::stdin().read_line(&mut password).unwrap();

    match app.login(username.trim(), password.trim(), None) {
        Ok(res) => {
            println!("Logged in as: {}", res["info"]["username"]);
            if let Ok(chk) = app.check() {
                println!("Session check: {}", chk["message"]);
            }
            let _ = app.log("User logged in from Rust example");
        }
        Err(err) => eprintln!("Login failed: {}", err),
    }
}
