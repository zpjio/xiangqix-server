use std::fs;
use std::path::PathBuf;

use xqs_api::openapi::openapi_value;

fn main() {
    let mut output_path: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--output" {
            let p = args.next().expect("--output requires a file path");
            output_path = Some(PathBuf::from(p));
        } else {
            eprintln!("unknown argument: {arg}");
            std::process::exit(2);
        }
    }

    let doc = openapi_value();
    let mut json = serde_json::to_string_pretty(&doc).expect("format OpenAPI JSON");
    json.push('\n');

    if let Some(path) = output_path {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create output directory");
        }
        fs::write(&path, json).expect("write OpenAPI JSON file");
    } else {
        print!("{json}");
    }
}
