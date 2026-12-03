//! I/O under another name: ARC-003.

use std as s;
use std::os as o;
use std::*;
extern crate std as stdlib;

macro_rules! io {
    ($m:ident) => {
        std::$m::exists("x")
    };
}

pub fn read() -> bool {
    s::fs::exists("x").is_ok() && std :: net :: TcpStream::connect("x").is_ok()
}

use r#std as raw;

macro_rules! via {
    ($s:ident) => {
        $s::fs::read("x")
    };
}

pub fn more() {
    let _ = via!(std);
}
