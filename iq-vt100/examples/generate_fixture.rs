mod generate;

#[path = "../tests/helpers/mod.rs"]
mod helpers;

fn main() {
    let (dir, inputs) = generate::fixture("tests/data/fixtures");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir(&dir).unwrap();

    let mut prev_input = vec![];
    for (i, input) in (1..).zip(inputs) {
        std::fs::write(dir.join(format!("{i}.typescript")), &input).unwrap();

        prev_input.extend(input);
        let mut term = vt100::Parser::default();
        term.process(&prev_input);
        let screen = helpers::FixtureScreen::from_screen(term.screen());

        let output_file = std::fs::File::create(dir.join(format!("{i}.json"))).unwrap();
        serde_json::to_writer_pretty(output_file, &screen).unwrap();
    }
}
