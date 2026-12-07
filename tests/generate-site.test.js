"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const script = fs.readFileSync(path.join(__dirname, "..", "scripts", "Generate_Site_mkDocs.sh"), "utf8");

// Text lines of each macOS `sed -i '' "1i\` insertion, up to the closing quote.
function macInsertions() {
  const blocks = [];
  const pattern = /sed -i '' "1i\\\\\n([\s\S]*?)\n\s*" "/g;
  for (const match of script.matchAll(pattern)) blocks.push(match[1].split("\n"));
  return blocks;
}

test("macOS sed insertions are not indented", () => {
  const blocks = macInsertions();
  // Six index page titles, the per-sheet title, and eight redirects.
  assert.equal(blocks.length, 15);
  for (const lines of blocks) {
    for (const line of lines) {
      // BSD sed keeps leading whitespace, which hides "Title:" metadata from
      // MkDocs and front matter from Jekyll.
      assert.doesNotMatch(line, /^\s/, `indented insertion line: ${JSON.stringify(line)}`);
    }
  }
});
