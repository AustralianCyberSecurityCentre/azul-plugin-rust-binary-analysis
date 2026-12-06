use lief::generic::Section;
use lief::pe::Binary;

use crate::patterns::pdb_path;

pub fn extract_pdb_path(binary: &Binary) -> Option<String> {
    match binary.section_by_name(".rdata") {
        Some(section) => pdb_path(section.content()),
        None => None,
    }
}
