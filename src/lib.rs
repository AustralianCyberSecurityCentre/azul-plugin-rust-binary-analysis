use json::{JsonValue, object};
use lief::Binary;
use std::{fs, path};

use crate::{
    extractors::{elf::extract_version, pe::extract_pdb_path},
    patterns::{
        DependencyData, RustcVersionData, extract_cargo_home_directory, extract_dependencies,
        extract_rustc_commit, pdb_path, rustc_version,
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
        let haystack = fs::read(&path)?;

        // Attempt to get a lief binary object and produce the haystack for regex'ing later
        // We cannot reliably use binary.write_to_bytes() as target may not be a valid binary
        let bin = match Binary::from(&mut file) {
            Some(Binary::ELF(bin)) => Some(Binary::ELF(bin)),
            Some(Binary::PE(bin)) => Some(Binary::PE(bin)),
            Some(Binary::COFF(bin)) => Some(Binary::COFF(bin)),
            Some(Binary::MachO(bin)) => Some(Binary::MachO(bin)),
            None => None,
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

    fn dependency_extraction(&self) -> (Vec<DependencyData>, bool) {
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
    dependencies: Vec<DependencyData>,
    pdb_path: Option<String>,
    cargo_home: Option<String>,
    dependency_hash: blake3::Hash,
    dependency_hash_precise: blake3::Hash,
    error: Option<String>,
}

impl TargetData {
    fn from_target(target: &Target) -> Self {
        // Switch to metadata/version
        let rustc_version = target.version_str_extraction();
        let rustc_commit = target.rustc_commit_extraction();

        let pdb_path = target.pdb_path_extraction();
        let cargo_home = target.cargo_home_directory_extraction();

        let (dependencies, dep_err) = target.dependency_extraction();
        let dependency_hash = dependency_name_hash(&dependencies);
        let dependency_hash_precise = dependency_name_and_version_hash(&dependencies);

        Self {
            rustc_version,
            rustc_commit,
            dependencies,
            pdb_path,
            cargo_home,
            dependency_hash,
            dependency_hash_precise,
            error: if dep_err {
                Some("Could not get all dependencies".to_string())
            } else {
                None
            },
        }
    }

    fn to_json(self) -> JsonValue {
        let mut data = object!();

        match self.rustc_version {
            Some(version) => {
                data["rustc_version"] = version.rustc_version.into();
                data["rustc_version_short_hash"] = version.rustc_partial_hash.into();
                data["rustc_version_commit_date"] = version.date.into();
            }
            None => {}
        }

        match self.rustc_commit {
            Some(commit) => {
                data["rustc_version_full_hash"] = commit.into();
            }
            None => {}
        }

        if !self.dependencies.is_empty() {
            let mut names = Vec::new();
            let mut names_with_version = Vec::new();
            for d in self.dependencies {
                names.push(d.name.clone());
                names_with_version.push(format!("{}-{}", d.name, d.version.to_string()));
            }

            data["rust_dependency"] = names.into();
            data["rust_dependencies_with_version"] = names_with_version.into();
            data["rust_dependency_hash"] = self.dependency_hash.to_hex().to_string().into();
            data["rust_dependency_hash_precise"] =
                self.dependency_hash_precise.to_hex().to_string().into();
        }

        match self.pdb_path {
            Some(string) => data["pdb_path"] = string.into(),
            None => (),
        }
        match self.cargo_home {
            Some(string) => data["cargo_home"] = string.into(),
            None => (),
        }

        match self.error {
            Some(string) => data["error"] = string.into(),
            None => (),
        }
        data
    }
}
