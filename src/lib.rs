use json::{JsonValue, object};
use lief::Binary;
use std::{fs, path};

use crate::{
    extractors::{elf::extract_version, pe::extract_pdb_path},
    patterns::{
        DependencyData, RustcVersionData, extract_cargo_home_directory, extract_dependencies,
        extract_libraries, extract_rustc_commit, pdb_path, rustc_version,
    },
};

mod extractors;
mod patterns;

/// A Python module implemented in Rust. The name of this module must match
/// the `lib.name` setting in the `Cargo.toml`, else Python will not be able to
/// import the module.
#[pyo3::pymodule]
mod rust_binary_analysis {
    use pyo3::prelude::*;

    use crate::{Target, TargetData};
    #[pyfunction]
    pub fn analyze_binary(target: &str) -> String {
        let result = match Target::new(target) {
            Ok(t) => t,
            Err(error) => return format!("ERROR: {error:?}").to_string(),
        };

        TargetData::from_target(&result).to_json().to_string()
    }
}

struct Target {
    haystack: Vec<u8>,
    bin: Option<Binary>,
}

impl Target {
    fn new(path_str: &str) -> std::io::Result<Self> {
        let path: path::PathBuf = fs::canonicalize(path::Path::new(path_str))?;
        let mut file: fs::File = fs::File::open(&path)?;

        // Attempt to get a lief binary object and produce the haystack for regex'ing later
        let (haystack, bin) = match Binary::from(&mut file) {
            Some(Binary::ELF(mut bin)) => {
                let haystack = bin.write_to_bytes();
                (haystack, Some(Binary::ELF(bin)))
            }
            Some(Binary::PE(mut bin)) => {
                let haystack = bin.write_to_bytes();
                (haystack, Some(Binary::PE(bin)))
            }
            Some(Binary::COFF(bin)) => (fs::read(&path)?, Some(Binary::COFF(bin))),
            Some(Binary::MachO(bin)) => (fs::read(&path)?, Some(Binary::MachO(bin))),
            None => (fs::read(&path)?, None),
        };

        Ok(Self { haystack, bin })
    }
}

impl Target {
    fn version_str_extraction(&self) -> Option<RustcVersionData> {
        let version_data = match &self.bin {
            Some(Binary::ELF(bin)) => extract_version(bin),
            _ => return rustc_version(&self.haystack),
        };

        // If shortcut didn't work, try search of whole binary
        match version_data {
            Some(data) => Some(data),
            None => rustc_version(&self.haystack),
        }
    }

    fn rustc_commit_extraction(&self) -> Option<String> {
        extract_rustc_commit(&self.haystack)
    }

    fn library_extraction(&self) -> Vec<String> {
        extract_libraries(&self.haystack)
    }

    fn dependency_extraction(&self) -> Vec<DependencyData> {
        extract_dependencies(&self.haystack)
    }

    fn cargo_home_directory_extraction(&self) -> Option<String> {
        extract_cargo_home_directory(&self.haystack)
    }

    fn pdb_path_extraction(&self) -> Option<String> {
        match &self.bin {
            Some(Binary::PE(bin)) => match extract_pdb_path(bin) {
                Some(s) => Some(s),
                None => pdb_path(&self.haystack),
            },
            Some(Binary::ELF(_bin)) => None,
            Some(Binary::COFF(_bin)) => None,
            Some(Binary::MachO(_bin)) => None,
            _ => pdb_path(&self.haystack),
        }
    }
}

fn dependency_name_hash(deps: &Vec<DependencyData>) -> blake3::Hash {
    // Produces a hash of all dependency names found in binary
    let mut hasher = blake3::Hasher::new();
    for dep in deps {
        hasher.update(dep.name.as_bytes());
    }
    hasher.finalize()
}

fn dependency_name_and_version_hash(deps: &Vec<DependencyData>) -> blake3::Hash {
    // Produces a hash of all dependency names and versions found in binary
    let mut hasher = blake3::Hasher::new();
    for dep in deps {
        hasher.update(dep.name.as_bytes());
        hasher.update(dep.version.to_string().as_bytes());
    }
    hasher.finalize()
}

#[derive(Debug)]
struct TargetData {
    rustc_version: Option<RustcVersionData>,
    rustc_commit: Option<String>,
    libs: Vec<String>,
    dependencies: Vec<DependencyData>,
    pdb: Option<String>,
    cargo_home: Option<String>,
    dependency_hash: blake3::Hash,
    dependency_hash_precise: blake3::Hash,
}

impl TargetData {
    fn from_target(target: &Target) -> Self {
        // Switch to metadata/version
        let rustc_version = target.version_str_extraction();
        let rustc_commit = target.rustc_commit_extraction();

        let libs = target.library_extraction();

        let pdb = target.pdb_path_extraction();
        let cargo_home = target.cargo_home_directory_extraction();

        let dependencies = target.dependency_extraction();
        let dependency_hash = dependency_name_hash(&dependencies);
        let dependency_hash_precise = dependency_name_and_version_hash(&dependencies);

        Self {
            rustc_version,
            rustc_commit,
            libs,
            dependencies,
            pdb,
            cargo_home,
            dependency_hash,
            dependency_hash_precise,
        }
    }

    fn to_json(self) -> JsonValue {
        let mut data = object!();

        match self.rustc_version {
            Some(version) => {
                data["rustc_version"] = version.rustc_version.into();
                data["rustc_version_partial_hash"] = version.rustc_partial_hash.into();
                data["rustc_version_string_date"] = version.date.into();
            }
            None => {}
        }

        match self.rustc_commit {
            Some(commit) => {
                data["rustc_commit"] = commit.into();
            }
            None => {}
        }

        if !self.libs.is_empty() {
            // data["rust_libs"] = array![self.libs];
            data["rust_libs"] = self.libs.into();
        }

        if !self.dependencies.is_empty() {
            let mut deps = object!();
            for d in self.dependencies {
                deps[d.name] = d.version.to_string().into();
            }
            data["rust_dependencies"] = deps;
        }

        match self.pdb {
            Some(string) => data["pdb"] = string.into(),
            None => (),
        }
        match self.cargo_home {
            Some(string) => data["cargo_home"] = string.into(),
            None => (),
        }

        data["dependency_hash"] = self.dependency_hash.to_hex().to_string().into();
        data["dependency_hash_precise"] = self.dependency_hash_precise.to_hex().to_string().into();

        data
    }
}

// pub fn analyze_binary(target: &String) -> String {
//     let result = match Target::new(target) {
//         Ok(t) => t,
//         Err(error) => return format!("ERROR: {error:?}").to_string(),
//     };

//     TargetData::from_target(&result).to_json().to_string()
// }
