mod generate;

#[path = "../tests/helpers/mod.rs"]
mod helpers;

fn main() {
    let (path, inputs) = generate::fixture("fuzz/in");
    std::fs::write(path, inputs.flatten().collect::<Vec<u8>>()).unwrap();
}
