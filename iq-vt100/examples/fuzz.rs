use std::io::Read as _;

#[path = "fuzz/check.rs"]
mod check;

fn read_byte() -> Option<u8> {
    let mut byte = [0];
    match std::io::stdin().read(&mut byte) {
        Ok(bytes) => {
            if bytes != 1 {
                return None;
            }
        }
        Err(e) => {
            eprintln!("{e}");
            return None;
        }
    }
    Some(byte[0])
}

fn main() {
    check::run(std::iter::from_fn(read_byte));
}
