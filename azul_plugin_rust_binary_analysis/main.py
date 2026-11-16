"""Azul Plugin To Analyze Rust Binaries."""

import datetime
import json

import rust_binary_analysis
from azul_runner import (
    BinaryPlugin,
    Feature,
    FeatureType,
    Job,
    State,
    add_settings,
    cmdline_run,
)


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
        # Feature("pdb_path", desc="PDB filepath for PE debug information", type=FeatureType.String),
    ]

    def execute(self, job: Job):
        """Run the plugin."""
        path = job.get_data().get_filepath()

        data = rust_binary_analysis.analyze_binary(path)

        if data[:7] == "ERROR: ":
            return State(
                State.Label.COMPLETED_WITH_ERRORS,
                "Completed with some errors.",
                data,
            )

        json_data = json.loads(data)

        if "pdb_path" in json_data:
            # Normalize to match other plugins
            json_data["pe_debug_codeview_filename"] = json_data.pop("pdb_path")

        if "rustc_version_commit_date" in json_data:
            date_str = json_data["rustc_version_commit_date"]
            json_data["rustc_version_commit_date"] = datetime.date.fromisoformat(date_str)

        if "error" in json_data:
            error = json_data.pop("error")
            self.add_many_feature_values(json_data)
            return State(
                State.Label.COMPLETED_WITH_ERRORS,
                "Completed with some errors.",
                error,
            )

        self.add_many_feature_values(json_data)


def main():
    """Plugin command-line entrypoint."""
    cmdline_run(plugin=AzulPluginRustBinaryAnalysis)


if __name__ == "__main__":
    main()
