# Azul Plugin Rust Binary Analysis

Azul Plugin To Analyze Rust Binaries. 

The primary goal is to extract artifacts found within Rust binaries. 

This is a mix code plugin. It utilizes a Rust library compiled to python bindings to do the majority of the binary analysis. 

## Installation

### Rust and pre-setup 
You will need to have a rust build chain that meets the version requirement in the [Cargo toml](/Cargo.toml). Use your system package installer or use [rustup](https://rustup.rs/)

Next, the Rust version database must be generated. Run the following command from this projects root directory.
```bash
python3 ./scripts/release_db_gen.py
```

### Python
```bash
pip install azul-plugin-rust-binary-analysis
```

### Development editable install

When doing an editable install of a core package so it can be modified it is recommended to use the command:

```bash
# editable_mode=strict ensures that pylance will still work in vscode.
 pip install -e . --config-settings editable_mode=strict
```

## Usage

A default entrypoint has been defined in `pyproject.toml`, which will run `main()` in `azul_plugin_rust_binary_analysis/main.py`

```bash
$ azul-plugin-rust-binary-analysis --help
usage: azul-plugin-rust-binary-analysis [-h] [-c NAME VALUE] [-v] [-q] [--server SERVER] [--job-limit NUM] [-e ENTITY_ID] [-o] [--output-folder OUTPUT_FOLDER] [-s TYPE FILENAME] [files]

Run an Azul plugin.

positional arguments:
  files                 Run plugin over file/folder recursively. Use - for stdin. Files will be loaded as 'content' streams.

options:
  -h, --help            show this help message and exit
  -c NAME VALUE, --config NAME VALUE
                        Provides config values for the plugin (and overrides values in config files). Only simple values are supported. Can be used multiple times.
  -v, --verbose         Gives more verbose logging (pass once for info, twice for debug)
  -q, --quiet           Suppress warnings (log errors only). Overrides -v.
  --server SERVER       Fetch and execute jobs from the specified server. This is mutually exclusive with any of the local options below.
  --job-limit NUM       Exit after processing this many jobs. Only meaningful when connecting to a server.
  -e ENTITY_ID, --entity-id ENTITY_ID
                        Specify an entity-id for the entity to be processed. Most plugins should not require this to be explicitly set.
  -o, --output-json     Print JSON instead of human-readable summary.
  --output-folder OUTPUT_FOLDER
                        Write generated streams to this folder. Warning - Files are not neutered.
  -s TYPE FILENAME, --stream TYPE FILENAME
                        Read an input data stream of TYPE from the given FILENAME. Can be used multiple times.
```

```bash
azul-plugin-rust-binary-analysis ./path/to/binary 
----- AzulPluginRustBinaryAnalysis results -----
COMPLETED

events (1)

event for 02f2424a7307969996cc99beb2dcfe889b0377745a1c75cd86d929bf08bf652e:None
  {}
  output features:
    rust_dependencies_with_version: addr2line-0.27.1
                                    gimli-0.34.0
                                    rustc-demangle-0.1.28
                   rust_dependency: addr2line
                                    gimli
                                    rustc-demangle
              rust_dependency_hash: 5565c3cba7debb433285a54d6663a3803a56afa3c3c1abf5ea0987bcc42236f3
      rust_dependency_hash_precise: 22ab299dacfb0b7a5f9272ceea515ba10830cfc73434e3a3bde5c9ee99c1abb0
                     rustc_version: Inferred from rustc_version_full_hash - 1.99.0
           rustc_version_full_hash: b940084d7eb6a299eb4bfeb8e34901bc051e7ac4

Feature key:
  rust_dependencies_with_version:  Rust dependencies detected in the binary and their version
  rust_dependency:  Rust dependencies detected in the binary
  rust_dependency_hash:  blake3 hash of dependencies names found in alphabetical order
  rust_dependency_hash_precise:  blake3 hash of dependencies names and their versions in alphabetical order
  rustc_version:  The rustc version
  rustc_version_full_hash:  Git hash of the build of the compiler
```

## Python Package management

This python package is managed using a `pyproject.toml` file.

Standardisation of installing and testing the python package is handled through tox.
Tox commands include:

```bash
# Run all standard tox actions
tox
# Run linting only
tox -e style
# Run tests only
tox -e test
```

## Rust management

The Rust library is managed using a `Cargo.toml` file. The library is compiled to python bindings using `pyo3`.

Standardisation of installing and testing the Rust library is handled through Cargo.
Cargo commands include:
```bash
# Building 
cargo build
# formatter
cargo fmt
# Clean up build artifacts
cargo clean
```

When making the whole project, the Python Package will automatically build and handle Rust.

## Dependency management

Dependencies are managed in the pyproject.toml, Cargo.toml and debian.txt file.

Python version pinning is achieved using the `uv.lock` file.
Because the `uv.lock` file is configured to use a private UV registry, external developers using UV will need to delete the existing `uv.lock` file and update the project configuration to point to the publicly available PyPI registry instead.

To add new Python dependencies it's recommended to use uv with the command `uv add <new-package>`
    or for a dev package `uv add --dev <new-dev-package>`

Rust version pinning is achieved using the `Cargo.lock` file. 

To add new Rust dependencies it's recommended to use Cargo with the command `cargo add <new-package>`.

The tool used for linting and managing styling is `ruff` and it is configured via `pyproject.toml`

The debian.txt file manages the debian dependencies that need to be installed on development systems and docker images.

Sometimes the debian.txt file is insufficient and in this case the Dockerfile may need to be modified directly to
install complex dependencies.
