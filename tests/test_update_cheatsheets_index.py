import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


class IndexTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name)
        self.sheets = self.root / "cheatsheets"
        self.sheets.mkdir()
        (self.root / "scripts").mkdir()

        for name in ("Zulu.md", "Apple.md", "Alpha.md"):
            (self.sheets / name).write_text(
                "# Example", encoding="utf-8"
            )

    def generate(self):
        script = (
            Path(__file__).resolve().parents[1]
            / "scripts"
            / "Update_CheatSheets_Index.py"
        )

        subprocess.run(
            [sys.executable, str(script)],
            cwd=self.root / "scripts",
            check=True,
        )

        return (self.root / "Index.md").read_text(encoding="utf-8")

    def test_markdown_count_and_order(self):
        index = self.generate()

        self.assertIn("**3** cheat sheets available.", index)

        links = [
            line for line in index.splitlines()
            if "](cheatsheets/" in line
        ]

        self.assertEqual(links, [
            "[Alpha](cheatsheets/Alpha.md)",
            "[Apple](cheatsheets/Apple.md)",
            "[Zulu](cheatsheets/Zulu.md)",
        ])

    def test_ignores_text_file(self):
        expected = self.generate()

        (self.sheets / "notes.txt").write_text(
            "Notes", encoding="utf-8"
        )

        self.assertEqual(self.generate(), expected)

    def test_ignores_binary_file(self):
        expected = self.generate()

        (self.sheets / ".DS_Store").write_bytes(bytes([255, 254]))

        self.assertEqual(self.generate(), expected)


if __name__ == "__main__":
    unittest.main()
