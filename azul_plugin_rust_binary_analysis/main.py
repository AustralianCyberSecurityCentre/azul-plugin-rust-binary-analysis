"""Azul Plugin To Analyze Rust Binaries."""


import rust_binary_analysis
from azul_runner import (
    BinaryPlugin,
    Feature,
    FeatureType,
    Job,
    add_settings,
    cmdline_run,
)


class AzulPluginRustBinaryAnalysis(BinaryPlugin):
    """Azul Plugin To Analyze Rust Binaries."""

    VERSION = "2026.11.10"
    SETTINGS = add_settings(
        # Only select text files
        filter_data_types={"content": ["text/", "executable/"]},
    )
    FEATURES = [
        Feature("embedded_url", desc="URL found embedded in content", type=FeatureType.Uri),
        Feature("tag", desc="Any informational label about the sample", type=FeatureType.String),
        Feature("port", desc="Port used to communicate", type=FeatureType.Integer),
        Feature("compiletime", desc="DateTime the entity was compiled", type=FeatureType.Datetime),
        Feature("filepath", desc="Filepath on disk", type=FeatureType.Filepath),
    ]

    def execute(self, job: Job):
        """Run the plugin."""
        path = job.get_data().get_filepath()

        data = rust_binary_analysis.analyze_binary(path)

        print(data)


def main():
    """Plugin command-line entrypoint."""
    cmdline_run(plugin=AzulPluginRustBinaryAnalysis)


if __name__ == "__main__":
    main()
