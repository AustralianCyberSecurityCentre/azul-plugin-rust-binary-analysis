use lief::elf::Binary;

use crate::patterns::{RustcVersionData, rustc_version};

// These are all functions that will attempt to use fact underlying binary is an ELF to find information

pub fn extract_version(binary: &Binary) -> Option<RustcVersionData> {
    match binary.section_by_name(".comment") {
        Some(section) => {
            let version_data = match rustc_version(section.content()) {
                Some(data) => data,
                None => return None,
            };
            return Some(version_data);
        }
        None => return None,
    };
}
