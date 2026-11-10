"""Azul Plugin To Analyze Rust Binaries."""

import datetime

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

class AzulPluginRustBinaryAnalysis(BinaryPlugin):
    """Azul Plugin To Analyze Rust Binaries."""

    VERSION = "2026.11.10"
    SETTINGS = add_settings(
        # Only select text files
        filter_data_types={"content": ["text/", "executable/windows/"]},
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
        buf = job.get_data().read()

        if buf == b"add child":
            # Example of how to add a related entity
            c = self.add_child_with_data(
                {
                    "action": "deobfuscated",
                    "additional_key": "XOR 0x43",
                    "additional_key2": "something relevant",
                },
                b"the data buffer extracted",
            )
            c.add_feature_values("tag", "A USEFUL TAG")

        if buf == b"error":
            return State(
                State.Label.ERROR_EXCEPTION,
                "Example Error",
                "This file contained the magic error word",
            )

        self.add_feature_values("tag", "This is an example of an ordinary string feature")
        # Example URI feature type
        self.add_feature_values("embedded_url", ["https://example.uri:8080/feature", "https://another.uri:8081"])
        # Example FeatureValue with OPTIONAL kwargs
        self.add_feature_values("port", FV(8080, offset=0x10000, label="optional info", size=4))
        # Example datetime
        self.add_feature_values("compiletime", datetime.datetime(2021, 3, 17, 23, 10, 5))
        # Example Filepath
        self.add_feature_values("filepath", "/path/to/a/bad/file.exe")


def main():
    """Plugin command-line entrypoint."""
    cmdline_run(plugin=AzulPluginRustBinaryAnalysis)


if __name__ == "__main__":
    main()
