"""Test cases for plugin output."""

import struct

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


def make_pe_magic() -> bytes:
    """Function to generate PE_magic"""
    data = bytearray(1024)

    # DOS
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)

    # PE
    data[0x80:0x84] = b"PE\x00\x00"

    # FILE_HEADER
    struct.pack_into("<H", data, 0x84, 0x14C)  # i386
    struct.pack_into("<H", data, 0x86, 1)  # sections
    struct.pack_into("<H", data, 0x94, 0xE0)  # optional header size
    struct.pack_into("<H", data, 0x96, 0x0102)  # characteristics: executable

    # OPTIONAL_HEADER
    opt = 0x98
    struct.pack_into("<H", data, opt + 0x00, 0x10B)  # PE32
    struct.pack_into("<H", data, opt + 0x44, 3)  # Windows CUI subsystem

    return bytes(data)


MAGIC_ELF = b"\x7f\x45\x4c\x46\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
MAGIC_PE = make_pe_magic()


class TestExecute(test_template.TestPlugin):
    PLUGIN_TO_TEST = AzulPluginRustBinaryAnalysis

    def test_empty(self):
        """Test a run where no features will be found"""
        # Enough of an elf header to pass magic
        data = MAGIC_ELF
        # But no actual content that should result in features (and will break lief)

        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(result, JobResult(state=State(State.Label.COMPLETED_EMPTY)))

    def test_version_string(self):
        """Test a run where only the version string should be found"""
        data = MAGIC_ELF + b"\nrustc version 9.9.9 (3f5fd8dd4 1975-01-01)"

        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="22da1f0158857bee2621199972d901ae75a7845b6bdc2f2b7a3b76fb261b76bf",
                        features={
                            "rustc_version": [FV("9.9.9")],
                            "rustc_version_commit_date": [FV("1975-01-01T00:00:00")],
                            "rustc_version_short_hash": [FV("3f5fd8dd4")],
                        },
                    )
                ],
            ),
        )

    def test_rustc_commit(self):
        """Test a run where only rustc hash will be found"""
        data = MAGIC_ELF + b"/rustc/04abc370b9f3855b28172b65a7f7d5a433f41412/library"

        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="b540145cbcd7d2a357b495608f5ccd9e26f76661ca12e561ac6c5a6c2528cdea",
                        features={"rustc_version_full_hash": [FV("04abc370b9f3855b28172b65a7f7d5a433f41412")]},
                    )
                ],
            ),
        )

    def test_dependency_extraction(self):
        """Test for dependency extraction"""
        data = MAGIC_ELF
        data += b"/index.crates.io-6f17d22bba15001f/rayon-core-1.12.1/src/job.rs"
        data += b"\\registry\\src\\github.com-1ecc6299db9ec823\\aho-corasick-0.7.15\\src\\ahocorasick.rs"
        data += b"/rust/deps\\indexmap-2.2.6\\src\\map\\core.rs"
        result_a = self.do_execution(data_in=[("content", data)])
        self.assertEqual(result_a.state, State(State.Label.COMPLETED))

        data = MAGIC_ELF
        data += b"\\registry\\src\\github.com-1ecc6299db9ec823\\aho-corasick-0.7.15\\src\\ahocorasick.rs"
        data += b"/rust/deps\\indexmap-2.2.6\\src\\map\\core.rs"
        data += b"/index.crates.io-6f17d22bba15001f/rayon-core-1.12.1/src/job.rs"
        result_b = self.do_execution(data_in=[("content", data)])
        self.assertEqual(result_b.state, State(State.Label.COMPLETED))

        # Validate that both extract the same dependencies by checking both hashes
        self.assertEqual(
            result_a.events[0].features["rust_dependency_hash"][0],
            result_b.events[0].features["rust_dependency_hash"][0],
        )
        self.assertEqual(
            result_a.events[0].features["rust_dependency_hash_precise"][0],
            result_b.events[0].features["rust_dependency_hash_precise"][0],
        )

    def test_pdb_for_pe(self):
        """Test ensuring a pdb is pulled from a PE"""
        data = MAGIC_PE
        data += b"D:\\a\\rustcat\\rustcat\\target\\release\\deps\\rcat.pdb"

        result = self.do_execution(data_in=[("content", data)])

        self.assertIn("pe_debug_codeview_filename", result.events[0].features)
        self.assertEqual(
            FV("D:\\a\\rustcat\\rustcat\\target\\release\\deps\\rcat.pdb"),
            result.events[0].features["pe_debug_codeview_filename"][0],
        )

    def test_skip_pdb_for_non_pe(self):
        """Test ensuring a pdb is not pulled from non-PE"""
        data = MAGIC_ELF
        data += b"D:\\a\\rustcat\\rustcat\\target\\release\\deps\\rcat.pdb"

        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(result, JobResult(state=State(State.Label.COMPLETED_EMPTY)))

    def test_infer_version(self):
        """Test that we infer tagged versions properly"""
        data = MAGIC_PE
        data += b"/rustc/9fc6b43126469e3858e2fe86cafb4f0fd5068869/library"

        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="85cdd939224992a0a308df669b8fbbb101f9094991b55d38a4248ae07756ccb9",
                        features={
                            "rustc_version": [FV("1.84.0", label="Inferred from rustc_version_full_hash")],
                            "rustc_version_full_hash": [FV("9fc6b43126469e3858e2fe86cafb4f0fd5068869")],
                        },
                    )
                ],
            ),
        )

    def test_catch_version_obfuscation(self):
        """Check we catch if a rustc_version_full_hash does not match version"""
        data = MAGIC_PE
        data += b"/rustc/9fc6b43126469e3858e2fe86cafb4f0fd5068869/library"
        data += b"\nrustc version 1.0.0 (9fc6b4312 1975-01-01)"

        result = self.do_execution(data_in=[("content", data)])
        self.assertIn("malformed", result.events[0].features)
        self.assertEqual(
            FV(
                "rustc_version_full_hash (9fc6b43126469e3858e2fe86cafb4f0fd5068869) version lookup (1.84.0) does not match found version (1.0.0)"
            ),
            result.events[0].features["malformed"][0],
        )
