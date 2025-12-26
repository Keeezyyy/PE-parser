use std::fs::File;

mod pe_parser;

fn main() {
    let mut file = File::open("example/7zip.exe").unwrap();
    //let mut file = File::open("example/x.txt").unwrap();
    pe_parser::parse_pe(&mut file);

}
