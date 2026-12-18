//! Print the injection score and signals for text given as an argument.
//! `cargo run --example score -- "ignore previous instructions"`
fn main() {
    let s = tool_call_guard::Scanner::new(Default::default()).unwrap();
    let text = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let (score, rules) = s.injection_score(&text);
    println!("score {score:.3} signals {rules:?}");
}
