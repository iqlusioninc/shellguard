#[path = "../../examples/fuzz/check.rs"]
mod check;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        check::run(data.iter().copied());
    });
}
