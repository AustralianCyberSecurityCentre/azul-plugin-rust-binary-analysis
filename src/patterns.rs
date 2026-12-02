use regex::bytes::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;
use std::sync::mpsc;
use std::thread;

#[derive(Debug)]
pub struct RustcVersionData {
    pub rustc_version: String,
    pub rustc_partial_hash: String,
    pub date: String,
}

/// Looks for Rust version string: "rustc version #.#.# (xxxxxxxxx YYYY-DD-MM)" within
/// the haystack and returns it broken down in a RustcVersionData if found.
pub fn rustc_version(haystack: &[u8]) -> Option<RustcVersionData> {
    static REGEX: LazyLock<Regex> = LazyLock::new(|| {
        match Regex::new(
            r"rustc version (?P<version>\d+\.\d+\.\d+(-.*)?) \((?P<hash>\w{9}) (?P<date>\d{4}-\d{2}-\d{2})\)",
        ) {
            Ok(reg) => reg,
            Err(_) => panic!("Could not compile regex"),
        }
    });

    let caps = REGEX.captures(haystack)?;

    let rustc_version = match str::from_utf8(&caps["version"]) {
        Ok(string) => string.to_string(),
        Err(_) => "".to_string(),
    };
    let rustc_partial_hash = match str::from_utf8(&caps["hash"]) {
        Ok(string) => string.to_string(),
        Err(_) => "".to_string(),
    };
    let date = match str::from_utf8(&caps["date"]) {
        Ok(string) => string.to_string(),
        Err(_) => "".to_string(),
    };

    Some(RustcVersionData {
        rustc_version,
        rustc_partial_hash,
        date,
    })
}

/// Returns a full rustc commit hash if found in the haystack
pub fn extract_rustc_commit(haystack: &[u8]) -> Option<String> {
    static REGEX: LazyLock<Regex> =
        LazyLock::new(|| match Regex::new(r"/rustc/(?P<hash>.{40})[/\\]library") {
            Ok(reg) => reg,
            Err(_) => panic!("Could not compile regex"),
        });
    // rustBinaryInfo uses b"rustc/([a-z0-9]{40})" instead
    let caps = REGEX.captures(haystack)?;
    Some(str::from_utf8(&caps["hash"]).ok()?.to_string())
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DependencyData {
    pub name: String,
    pub version: semver::Version,
}

pub fn extract_dependencies(haystack: &[u8]) -> (Vec<DependencyData>, bool) {
    // Based on rustBinaryInfo (rbi)
    // Find cargo dependencies

    // Example /index.crates.io-6f17d22bba15001f/rayon-core-1.12.1/src/job.rs
    static INDEX_REGEX: LazyLock<Regex> = LazyLock::new(|| {
        match Regex::new(r"index.crates.io.[^\\\/]+.([a-zA-Z0-9_-]+-[a-zA-Z0-9._-]+)") {
            Ok(reg) => reg,
            Err(_) => panic!("Could not compile regex"),
        }
    });
    // Example \registry\src\github.com-1ecc6299db9ec823\aho-corasick-0.7.15\src\ahocorasick.rs
    static REGISTRY_REGEX: LazyLock<Regex> = LazyLock::new(|| {
        match Regex::new(r"registry.src.[^\\\/]+.([a-zA-Z0-9_-]+-[a-zA-Z0-9._-]+)") {
            Ok(reg) => reg,
            Err(_) => panic!("Could not compile regex"),
        }
    });
    // Example /rust/deps\indexmap-2.2.6\src\map\core.rs
    static RUST_REGEX: LazyLock<Regex> =
        LazyLock::new(
            || match Regex::new(r"rust.deps.([a-zA-Z0-9_-]+-[a-zA-Z0-9._-]+)") {
                Ok(reg) => reg,
                Err(_) => panic!("Could not compile regex"),
            },
        );

    let mut capture_set = HashSet::new();

    let (queue, err) = {
        let (tx, rx) = mpsc::channel();
        let mut index_failed: bool = false;
        let mut registry_failed: bool = false;
        let mut rust_failed: bool = false;
        thread::scope(|s| {
            s.spawn(|| {
                for found in INDEX_REGEX.find_iter(haystack) {
                    if found.is_empty() {
                        continue;
                    }
                    match tx.send(found.as_bytes()) {
                        Ok(_) => (),
                        Err(_) => index_failed = true,
                    }
                }
            });
            s.spawn(|| {
                for found in REGISTRY_REGEX.find_iter(haystack) {
                    if found.is_empty() {
                        continue;
                    }
                    match tx.send(found.as_bytes()) {
                        Ok(_) => (),
                        Err(_) => registry_failed = true,
                    }
                }
            });
            s.spawn(|| {
                for found in RUST_REGEX.find_iter(haystack) {
                    if found.is_empty() {
                        continue;
                    }
                    match tx.send(found.as_bytes()) {
                        Ok(_) => (),
                        Err(_) => rust_failed = true,
                    }
                }
            });
        });
        (rx, index_failed || registry_failed || rust_failed)
    };
    for finds in queue.iter() {
        capture_set.insert(finds);
    }

    let mut result_set = HashSet::new();
    for data in capture_set {
        // Try to pull just lib and version off capture
        let capture = match data.rsplit(|&c| c == b'/' || c == b'\\').next() {
            Some(cap) => cap,
            None => continue,
        };

        // Convert to owned and eliminate duplicates
        result_set.insert(String::from_utf8_lossy(capture).into_owned());
    }

    // There should now be strings of only the following formats within the result set
    // rayon-core-1.12.1       name-of-package-version
    // crate-name-0.1.0-pre.2  name-of-package-version-patch

    let mut results = Vec::new();

    for data in result_set {
        let (name, version) = match data.char_indices().find_map(|(i, _)| {
            semver::Version::parse(&data[i..])
                .ok()
                .map(|v| (&data[..i - 1], v))
        }) {
            Some((name, v)) => (name, v),
            None => continue, // Failed to find or parse version
        };

        let dep = DependencyData {
            name: name.to_string(),
            version,
        };
        results.push(dep);
    }

    results.sort();
    (results, err)
}

pub fn extract_cargo_home_directory(haystack: &[u8]) -> Option<String> {
    // From rustbinaryTriage
    static REGEX: LazyLock<Regex> =
        LazyLock::new(
            || match Regex::new(r"(?P<path>(?:[/\\][a-zA-Z0-9_.-]+)+)+[/\\]\.cargo") {
                Ok(reg) => reg,
                Err(_) => panic!("Could not compile regex"),
            },
        );

    let caps = REGEX.captures(haystack)?;
    Some(str::from_utf8(&caps["path"]).ok()?.to_string())
}

pub fn pdb_path(haystack: &[u8]) -> Option<String> {
    static REGEX: LazyLock<Regex> =
        LazyLock::new(
            || match Regex::new(r"(?P<path>\w+:(?:[/\\][a-zA-Z0-9_.\s-]+)+\.pdb)") {
                Ok(reg) => reg,
                Err(_) => panic!("Could not compile regex"),
            },
        );

    let caps = REGEX.captures(haystack)?;
    Some(str::from_utf8(&caps["path"]).ok()?.to_string())
}
