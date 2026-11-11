use rust_binary_analysis::analyze_binary;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    // TODO: proper access of vars
    let query: &String = &args[1];

    println!("{}", analyze_binary(query))
}
