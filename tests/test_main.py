"""Test cases for plugin output."""

import datetime

from azul_runner import (
    DATA_HASH,
    FV,
    Event,
    EventData,
    EventParent,
    JobResult,
    State,
    test_template,
    DataLabel,
)

from azul_plugin_rust_binary_analysis.main import AzulPluginRustBinaryAnalysis


class TestExecute(test_template.TestPlugin):
    PLUGIN_TO_TEST = AzulPluginRustBinaryAnalysis

    def test_fail(self):
        """Test a run where an error status is raised"""
        data = b"error"
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(
                    State.Label.ERROR_EXCEPTION,
                    failure_name="Example Error",
                    message="This file contained the magic error word",
                )
            ),
        )

    def test_execute(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "cd8764f579d38406fe77ab8ebcc4cec82e3ceef1d769ea2e9b84a866b6d0a119",
            "Malicious Windows 32EXE key logger and credential stealer.",
        )
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="cd8764f579d38406fe77ab8ebcc4cec82e3ceef1d769ea2e9b84a866b6d0a119",
                        features={
                            "compiletime": [FV("2021-03-17T23:10:05")],
                            "embedded_url": [FV("https://another.uri:8081"), FV("https://example.uri:8080/feature")],
                            "filepath": [FV("/path/to/a/bad/file.exe")],
                            "port": [FV("8080", label="optional info", offset=65536, size=4)],
                            "tag": [FV("This is an example of an ordinary string feature")],
                        },
                    )
                ],
            ),
        )

    def test_add_child(self):
        """Test a successful normal run that adds a child"""
        data = b"add child"
        child_data = b"the data buffer extracted"
        child_hash = DATA_HASH(child_data).hexdigest()
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="f86952a45bc58180d40ccaf12d05a2754687ccbc7d581f6e93d7a69b8f27e578",
                        features={
                            "compiletime": [FV(datetime.datetime(2021, 3, 17, 23, 10, 5))],
                            "embedded_url": [
                                FV("https://another.uri:8081"),
                                FV("https://example.uri:8080/feature"),
                            ],
                            "filepath": [FV("/path/to/a/bad/file.exe")],
                            "port": [FV(8080, label="optional info", offset=65536, size=4)],
                            "tag": [FV("This is an example of an ordinary string feature")],
                        },
                    ),
                    Event(
                        sha256=child_hash,
                        parent=EventParent(
                            sha256="f86952a45bc58180d40ccaf12d05a2754687ccbc7d581f6e93d7a69b8f27e578",
                        ),
                        relationship={
                            "action": "deobfuscated",
                            "additional_key": "XOR 0x43",
                            "additional_key2": "something relevant",
                        },
                        data=[EventData(hash=child_hash, label=DataLabel.CONTENT)],
                        features={"tag": [FV("A USEFUL TAG")]},
                    ),
                ],
                data={child_hash: b""},
            ),
        )

