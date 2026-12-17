#![forbid(unsafe_code)]

fn main() -> std::io::Result<()> {
    let request = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let reply = velox_session::call(&request)?;
    println!("{reply}");
    if !reply.starts_with("OK ") {
        std::process::exit(2);
    }
    Ok(())
}
