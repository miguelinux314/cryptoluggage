"""tools/release.py: the pure parts of the checkpoint mode (the version bump and the notes); the builds need containers."""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("release_tool", os.path.join(os.path.dirname(HERE), "tools", "release.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class TestCheckpointVersion(unittest.TestCase):
    def test_a_dev_version_is_split_into_the_base_and_the_number(self):
        found = release.DEV_VERSION.match("4.0.1.dev0")
        self.assertEqual((found.group(1), int(found.group(2))), ("4.0.1", 0))
        self.assertEqual(int(release.DEV_VERSION.match("12.3.45.dev17").group(2)), 17)

    def test_release_and_other_versions_are_not_checkpoints(self):
        for version in ("4.0.1", "4.0.1rc1", "4.0.1.dev", "4.0.dev1", "4.0.1.dev1.post2"):
            self.assertIsNone(release.DEV_VERSION.match(version), msg=version)

    def test_the_notes_come_from_the_unreleased_section_of_the_base_version(self):
        changelog = "# Changelog\n\n## v4.0.1 - unreleased\n\n### Added\n\n- one\n\n## v4.0.0 - 2026-12-01\n\n- old\n"
        self.assertEqual(release.changelog_section(changelog, "4.0.1"), "### Added\n\n- one")


if __name__ == "__main__":
    unittest.main()
