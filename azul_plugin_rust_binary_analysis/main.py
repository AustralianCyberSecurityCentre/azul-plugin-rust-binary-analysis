"""Azul Plugin To Analyze Rust Binaries."""

import datetime
import json
from importlib.resources import files

from azul_runner import (
    FV,
    BinaryPlugin,
    Feature,
    FeatureType,
    Job,
    State,
    add_settings,
    cmdline_run,
)

import rust_binary_analysis
from azul_plugin_rust_binary_analysis.rust_db_info import RustVersionLookup

db_path = files("azul_plugin_rust_binary_analysis") / "data" / "rust_releases.db"
rvl = RustVersionLookup(str(db_path))


class AzulPluginRustBinaryAnalysis(BinaryPlugin):
    """Azul Plugin To Analyze Rust Binaries."""

    VERSION = "2026.11.10"
    SETTINGS = add_settings(
        filter_data_types={"content": ["executable/"]},
    )
    FEATURES = [
        Feature("rustc_version", desc="The rustc version", type=FeatureType.String),
        Feature(
            "rustc_version_short_hash", desc="Git short hash of the build of the compiler", type=FeatureType.String
        ),
        Feature("rustc_version_commit_date", desc="Commit date of the compiler", type=FeatureType.Datetime),
        Feature("rustc_version_full_hash", desc="Git hash of the build of the compiler", type=FeatureType.String),
        Feature("rust_dependency", desc="Rust dependencies detected in the binary", type=FeatureType.String),
        Feature(
            "rust_dependencies_with_version",
            desc="Rust dependencies detected in the binary and their version",
            type=FeatureType.String,
        ),
        Feature(
            "rust_dependency_hash",
            desc="blake3 hash of dependencies names found in alphabetical order",
            type=FeatureType.String,
        ),
        Feature(
            "rust_dependency_hash_precise",
            desc="blake3 hash of dependencies names and their versions in alphabetical order",
            type=FeatureType.String,
        ),
        Feature("cargo_home", desc="the storage directory used by Cargo", type=FeatureType.String),
        Feature("pe_debug_codeview_filename", desc="PDB filepath for PE debug information", type=FeatureType.Filepath),
    ]

    def execute(self, job: Job):
        """Run the plugin."""
        alternate_state = None
        path = job.get_data().get_filepath()

        data = rust_binary_analysis.analyze_binary(path)

        if data[:7] == "ERROR: ":
            return State(
                State.Label.COMPLETED_WITH_ERRORS,
                "Completed with some errors.",
                data,
            )

        json_data = json.loads(data)

        # Fix / convert returned data
        if "pdb_path" in json_data:
            # Normalize to match other plugins
            json_data["pe_debug_codeview_filename"] = json_data.pop("pdb_path")

        if "rustc_version_commit_date" in json_data:
            date_str = json_data["rustc_version_commit_date"]
            json_data["rustc_version_commit_date"] = datetime.date.fromisoformat(date_str)

        if "error" in json_data:
            error = json_data.pop("error")
            alternate_state = State(
                State.Label.COMPLETED_WITH_ERRORS,
                "Completed with some errors.",
                error,
            )

        # Validation
        ## Check version and hash match
        if ("rustc_version_full_hash" in json_data) and ("rustc_version" in json_data):
            version = rvl.get_version_info(json_data["rustc_version_full_hash"])
            if version:
                if not version.version == json_data["rustc_version"]:
                    self.is_malformed(
                        f"rustc_version_full_hash ({json_data['rustc_version_full_hash']}) version lookup ({version.version}) does not match found version ({json_data['rustc_version']})"
                    )

        # Inferences
        if ("rustc_version_full_hash" in json_data) and ("rustc_version" not in json_data):
            version = rvl.get_version_info(json_data["rustc_version_full_hash"])
            if version:
                label = "Inferred from rustc_version_full_hash"
                json_data["rustc_version"] = FV(version.version, label=label)

        self.add_many_feature_values(json_data)

        if alternate_state:
            return alternate_state


def main():
    """Plugin command-line entrypoint."""
    cmdline_run(plugin=AzulPluginRustBinaryAnalysis)


if __name__ == "__main__":
    main()
