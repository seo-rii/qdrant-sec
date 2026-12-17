//! Print (or with `--write`, splice into docs/SPEC.md) the generated capability table.

use sec_protocol::capability::{DOC_BEGIN, DOC_END, markdown_table};

fn main() {
    let table = markdown_table();
    if std::env::args().any(|a| a == "--write") {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/SPEC.md");
        let doc = std::fs::read_to_string(path).expect("read docs/SPEC.md");
        let begin = doc.find(DOC_BEGIN).expect("begin marker") + DOC_BEGIN.len();
        let end = doc.find(DOC_END).expect("end marker");
        let new = format!("{}\n\n{}\n{}", &doc[..begin], table.trim(), &doc[end..]);
        std::fs::write(path, new).expect("write docs/SPEC.md");
    } else {
        print!("{table}");
    }
}
