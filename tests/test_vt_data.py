"""Test cases for plugin output."""

from unittest import skip

from azul_runner import (
    FV,
    Event,
    JobResult,
    State,
    test_template,
)

from azul_plugin_rust_binary_analysis.main import AzulPluginRustBinaryAnalysis


class TestExecute(test_template.TestPlugin):
    PLUGIN_TO_TEST = AzulPluginRustBinaryAnalysis

    def test_vt_many_deps(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "01534a1849b197c03eb23c27d16ace7fc99778eeaa24953154e4f41afc712032",
            "VT sample made with rust. Over 50 dependencies, and a cargo home directory",
        )
        result = self.do_execution(data_in=[("content", data)])

        self.assertEqual(result.state, State(State.Label.COMPLETED))
        self.assertIn("rust_dependency_hash_precise", result.events[0].features)
        self.assertEqual(
            FV("835356da0c6e0f89258767fcdf43fe73c6e5263cf00f552d35a14aa84f1e98e3"),
            result.events[0].features["rust_dependency_hash_precise"][0],
        )
        self.assertIn("cargo_home", result.events[0].features)
        self.assertEqual(
            FV("/Users/ms57"),
            result.events[0].features["cargo_home"][0],
        )

    def test_vt_some_deps(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "322ac1edd3e37f39e83bd4c52a0b2648971833a79f80c26680d15d7b5ee0f7d8",
            "VT sample made with rust. Over 20 dependencies, and a cargo home directory",
        )
        result = self.do_execution(data_in=[("content", data)])

        self.assertEqual(result.state, State(State.Label.COMPLETED))
        self.assertIn("rust_dependency_hash_precise", result.events[0].features)
        self.assertEqual(
            FV("057c61495bb7f0ca983bdfb1069b8db7a3684d47d42d924476fd8bdd722d6eeb"),
            result.events[0].features["rust_dependency_hash_precise"][0],
        )
        self.assertIn("cargo_home", result.events[0].features)
        self.assertEqual(
            FV("/root"),
            result.events[0].features["cargo_home"][0],
        )

    def test_vt_exemplar(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "062c8921a78bc4bae87b950e22aac6ca9c2edfdd4b37c1c0caadd00467f357dc",
            "VT sample made with rust. Contains a majority of content desired.",
        )
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="062c8921a78bc4bae87b950e22aac6ca9c2edfdd4b37c1c0caadd00467f357dc",
                        features={
                            "rust_dependencies_with_version": [
                                FV("addr2line-0.22.0"),
                                FV("gimli-0.29.0"),
                                FV("log-0.4.22"),
                                FV("miniz_oxide-0.7.3"),
                                FV("rustc-demangle-0.1.24"),
                            ],
                            "rust_dependency": [
                                FV("addr2line"),
                                FV("gimli"),
                                FV("log"),
                                FV("miniz_oxide"),
                                FV("rustc-demangle"),
                            ],
                            "rust_dependency_hash": [
                                FV("dee42a4c9fe15580bb51d07267ba03696d9b4a85599b3a9db5448913b81773d2")
                            ],
                            "rust_dependency_hash_precise": [
                                FV("ff9bda412db7d6739b3f9f426139ecc3b47e275725991d204bf765f5d9fc6f52")
                            ],
                            "rustc_version": [FV("1.80.1")],
                            "rustc_version_commit_date": [FV("2024-08-06T00:00:00")],
                            "rustc_version_full_hash": [FV("3f5fd8dd41153bc5fdca9427e9e05be2c767ba23")],
                            "rustc_version_short_hash": [FV("3f5fd8dd4")],
                        },
                    )
                ],
            ),
        )

    def test_vt_explicit_dep_extract(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "43609c813c3084532073a22f24e931f24c04e118dcd972c6c8f0428637d9c0ff",
            "VT sample with rust. Lots of dependencies to get",
        )
        result = self.do_execution(data_in=[("content", data)])

        self.assertEqual(result.state, State(State.Label.COMPLETED))
        self.assertIn("rust_dependency_hash", result.events[0].features)
        self.assertEqual(
            FV("fbab3b13cea15179e3d2c173d234f05432ec2bf936f31a43af81b02b9b3727dd"),
            result.events[0].features["rust_dependency_hash"][0],
        )
        self.assertIn("cargo_home", result.events[0].features)
        self.assertEqual(
            FV("/Users/ms57"),
            result.events[0].features["cargo_home"][0],
        )

        self.assertIn("rust_dependencies_with_version", result.events[0].features)
        self.assertEqual(
            [
                FV("addr2line-0.21.0"),
                FV("adler-1.0.2"),
                FV("aes-0.7.5"),
                FV("aho-corasick-1.1.2"),
                FV("base64-0.13.0"),
                FV("block-buffer-0.10.3"),
                FV("byteorder-1.4.3"),
                FV("bytes-1.2.1"),
                FV("bzip2-0.4.3"),
                FV("bzip2-sys-0.1.11"),
                FV("chrono-0.4.22"),
                FV("constant_time_eq-0.1.5"),
                FV("core-foundation-0.9.3"),
                FV("crc32fast-1.3.2"),
                FV("crossbeam-channel-0.5.6"),
                FV("crossbeam-deque-0.8.2"),
                FV("crossbeam-epoch-0.9.11"),
                FV("daemonize-0.5.0"),
                FV("encoding_rs-0.8.31"),
                FV("flate2-1.0.24"),
                FV("futures-channel-0.3.24"),
                FV("futures-core-0.3.24"),
                FV("futures-util-0.3.24"),
                FV("generic-array-0.14.6"),
                FV("gethostname-0.2.3"),
                FV("gimli-0.28.0"),
                FV("h2-0.3.14"),
                FV("hashbrown-0.12.3"),
                FV("hashbrown-0.14.0"),
                FV("hmac-0.12.1"),
                FV("http-0.2.8"),
                FV("httparse-1.8.0"),
                FV("hyper-0.14.20"),
                FV("hyper-tls-0.5.0"),
                FV("idna-0.3.0"),
                FV("indexmap-1.9.1"),
                FV("ipnet-2.5.0"),
                FV("log-0.4.17"),
                FV("memchr-2.6.4"),
                FV("mime-0.3.16"),
                FV("miniz_oxide-0.5.4"),
                FV("native-tls-0.2.10"),
                FV("num-integer-0.1.45"),
                FV("object-0.32.0"),
                FV("once_cell-1.15.0"),
                FV("parking_lot-0.12.1"),
                FV("parking_lot_core-0.9.3"),
                FV("pbkdf2-0.10.1"),
                FV("percent-encoding-2.2.0"),
                FV("plist-1.3.1"),
                FV("rayon-1.5.3"),
                FV("rayon-core-1.9.3"),
                FV("regex-1.10.2"),
                FV("regex-automata-0.4.3"),
                FV("regex-syntax-0.8.2"),
                FV("reqwest-0.11.12"),
                FV("rustc-demangle-0.1.23"),
                FV("same-file-1.0.6"),
                FV("security-framework-2.7.0"),
                FV("serde_json-1.0.85"),
                FV("sha1-0.10.5"),
                FV("signal-hook-registry-1.4.0"),
                FV("slab-0.4.7"),
                FV("smallvec-1.10.0"),
                FV("socket2-0.4.7"),
                FV("socket2-0.5.5"),
                FV("sysinfo-0.23.13"),
                FV("time-0.1.44"),
                FV("time-0.3.15"),
                FV("tinyvec-1.6.0"),
                FV("tokio-1.33.0"),
                FV("tokio-native-tls-0.3.0"),
                FV("tokio-util-0.7.4"),
                FV("tracing-core-0.1.29"),
                FV("unicode-normalization-0.1.22"),
                FV("url-2.3.1"),
                FV("uuid-1.4.1"),
                FV("walkdir-2.3.2"),
                FV("want-0.3.0"),
                FV("xml-rs-0.8.4"),
                FV("zip-0.6.2"),
                FV("zstd-0.10.2"),
                FV("zstd-safe-4.1.6"),
            ],
            result.events[0].features["rust_dependencies_with_version"],
        )

    def test_vt_pdb(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "0f82d74827913f91363f25148c2767ae6273fd07256f5999f5e801325348487b",
            "VT sample with rust. Contains a pdb path and cargo home and only a rustc_version_full_hash",
        )
        result = self.do_execution(data_in=[("content", data)])

        self.assertEqual(result.state, State(State.Label.COMPLETED))
        self.assertIn("rust_dependency_hash_precise", result.events[0].features)
        self.assertEqual(
            FV("9425b6e75f1b5768652632eb429c76690d14c3648bf22162a9c18ea3e73c6707"),
            result.events[0].features["rust_dependency_hash_precise"][0],
        )
        self.assertIn("cargo_home", result.events[0].features)
        self.assertEqual(
            FV("\\Users\\runneradmin"),
            result.events[0].features["cargo_home"][0],
        )

        self.assertIn("pe_debug_codeview_filename", result.events[0].features)
        self.assertEqual(
            FV("D:\\a\\rustcat\\rustcat\\target\\release\\deps\\rcat.pdb"),
            result.events[0].features["pe_debug_codeview_filename"][0],
        )

        # Check inferring is working
        self.assertIn("rustc_version_full_hash", result.events[0].features)
        self.assertEqual(
            FV("e092d0b6b43f2de967af0887873151bb1c0b18d3"),
            result.events[0].features["rustc_version_full_hash"][0],
        )
        self.assertEqual(
            FV("1.62.1", label="Inferred from rustc_version_full_hash"),
            result.events[0].features["rustc_version"][0],
        )

    def test_vt_pe(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "7278969695395cf81c64d761722bae8db46d1e0e4906b00d93da7a264af56412",
            "VT sample with rust built for windows",
        )
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="7278969695395cf81c64d761722bae8db46d1e0e4906b00d93da7a264af56412",
                        features={
                            "cargo_home": [FV("\\Users\\runneradmin")],
                            "rust_dependencies_with_version": [FV("hashbrown-0.14.0"), FV("rustc-demangle-0.1.23")],
                            "rust_dependency": [FV("hashbrown"), FV("rustc-demangle")],
                            "rust_dependency_hash": [
                                FV("6fa144b6356015f1c7cb6e71746d823e7b4a9fea5295f5a935174d8321a060f8")
                            ],
                            "rust_dependency_hash_precise": [
                                FV("2efded1745d4ff473113e4020114b8a78968c6e26b0108d4d123920ca8d22e19")
                            ],
                            "rustc_version_full_hash": [FV("04abc370b9f3855b28172b65a7f7d5a433f41412")],
                        },
                    )
                ],
            ),
        )

    def test_same_malware(self):
        """Two VT samples that have the same rust insides"""
        data = self.load_test_file_bytes(
            "11c998005bcce297b6a0595b97281aca7a587b6bc1e6aa414609812108b3328c",
            "VT sample with rust",
        )
        result_a = self.do_execution(data_in=[("content", data)])
        self.assertEqual(result_a.state, State(State.Label.COMPLETED))

        data = self.load_test_file_bytes(
            "43609c813c3084532073a22f24e931f24c04e118dcd972c6c8f0428637d9c0ff",
            "VT sample with rust. Lots of dependencies to get",
        )
        result_b = self.do_execution(data_in=[("content", data)])
        self.assertEqual(result_b.state, State(State.Label.COMPLETED))

        self.assertEqual(
            result_a.events[0].features["rust_dependency_hash"][0],
            result_b.events[0].features["rust_dependency_hash"][0],
        )
        self.assertEqual(
            result_a.events[0].features["rust_dependency_hash_precise"][0],
            result_b.events[0].features["rust_dependency_hash_precise"][0],
        )

        self.assertEqual(
            result_a.events[0].features["cargo_home"][0],
            result_b.events[0].features["cargo_home"][0],
        )

    def test_vt_pe_exemplar(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "76ed8f18218a727314cfabfce76872cd2981f1e08c37b938161ef109d2fb6eb9",
            "VT sample with rust",
        )
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="76ed8f18218a727314cfabfce76872cd2981f1e08c37b938161ef109d2fb6eb9",
                        features={
                            "cargo_home": [FV("\\Users\\jiuyu")],
                            "rust_dependencies_with_version": [
                                FV("addr2line-0.21.0"),
                                FV("gimli-0.28.1"),
                                FV("libaes-0.7.0"),
                                FV("rustc-demangle-0.1.24"),
                            ],
                            "rust_dependency": [FV("addr2line"), FV("gimli"), FV("libaes"), FV("rustc-demangle")],
                            "rust_dependency_hash": [
                                FV("bf54fbcd4ce18dbe848ca50e7d7757d1fc96317c46b4f46e414608e5e11ea2d1")
                            ],
                            "rust_dependency_hash_precise": [
                                FV("76bf30e6d5cc265924d541ff3e039f501608657ee3799e02283900b4141f5554")
                            ],
                            "rustc_version_full_hash": [FV("b92758a9aef1cef7b79e2b72c3d8ba113e547f89")],
                        },
                    )
                ],
            ),
        )

    def test_made_on_kali(self):
        """Test an expected normal run"""
        data = self.load_test_file_bytes(
            "174be973b305e65aa1132819239687fc4eaf38ba5459a70879b740d517f94410",
            "VT sample with rust",
        )
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(
            result,
            JobResult(
                state=State(State.Label.COMPLETED),
                events=[
                    Event(
                        sha256="174be973b305e65aa1132819239687fc4eaf38ba5459a70879b740d517f94410",
                        features={
                            "cargo_home": [FV("/home/kali")],
                            "rust_dependencies_with_version": [
                                FV("addr2line-0.22.0"),
                                FV("aes-0.8.4"),
                                FV("base64ct-1.6.0"),
                                FV("cipher-0.4.4"),
                                FV("clap-3.2.25"),
                                FV("clap_lex-0.2.4"),
                                FV("const-oid-0.7.1"),
                                FV("der-0.5.1"),
                                FV("gimli-0.29.0"),
                                FV("hashbrown-0.12.3"),
                                FV("hashbrown-0.15.0"),
                                FV("indexmap-1.9.3"),
                                FV("miniz_oxide-0.7.4"),
                                FV("num-bigint-dig-0.8.4"),
                                FV("os_str_bytes-6.6.1"),
                                FV("pem-rfc7468-0.3.1"),
                                FV("rand-0.8.5"),
                                FV("rand_chacha-0.3.1"),
                                FV("rand_core-0.6.4"),
                                FV("rsa-0.6.1"),
                                FV("rustc-demangle-0.1.24"),
                                FV("smallvec-1.13.2"),
                                FV("strsim-0.10.0"),
                                FV("termcolor-1.4.1"),
                                FV("textwrap-0.16.1"),
                                FV("zeroize-1.8.1"),
                            ],
                            "rust_dependency": [
                                FV("addr2line"),
                                FV("aes"),
                                FV("base64ct"),
                                FV("cipher"),
                                FV("clap"),
                                FV("clap_lex"),
                                FV("const-oid"),
                                FV("der"),
                                FV("gimli"),
                                FV("hashbrown"),
                                FV("indexmap"),
                                FV("miniz_oxide"),
                                FV("num-bigint-dig"),
                                FV("os_str_bytes"),
                                FV("pem-rfc7468"),
                                FV("rand"),
                                FV("rand_chacha"),
                                FV("rand_core"),
                                FV("rsa"),
                                FV("rustc-demangle"),
                                FV("smallvec"),
                                FV("strsim"),
                                FV("termcolor"),
                                FV("textwrap"),
                                FV("zeroize"),
                            ],
                            "rust_dependency_hash": [
                                FV("3b78f50f473c0236ad705ab99ab5c5cda517523a7b3be83a56fb60b3db0b0a96")
                            ],
                            "rust_dependency_hash_precise": [
                                FV("1d0974db79464d50cd6493c6361659b53bd034ab65225657677882fe7c25d6f8")
                            ],
                            "rustc_version": [FV("1.84.0")],
                            "rustc_version_commit_date": [FV("2025-01-07T00:00:00")],
                            "rustc_version_full_hash": [FV("9fc6b43126469e3858e2fe86cafb4f0fd5068869")],
                            "rustc_version_short_hash": [FV("9fc6b4312")],
                        },
                    )
                ],
            ),
        )

    def test_not_rust(self):
        """Test on non-rust binary"""
        data = self.load_test_file_bytes(
            "86953a6ce9fb7bf8b7791b9c6b751120c35ee1df5590ba4ff447e21c29259e51",
            "VT sample without rust",
        )
        result = self.do_execution(data_in=[("content", data)])
        self.assertJobResult(result, JobResult(state=State(State.Label.COMPLETED_EMPTY)))
