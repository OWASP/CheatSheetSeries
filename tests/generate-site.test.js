"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const { commit, makeRepo, python, writeFiles } = require("./link-check/helpers");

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

const hasZipTools = spawnSync("bash", ["-c", "command -v zip && command -v unzip"]).status === 0;

test("deployment keeps the Atom feed on the site and in the downloadable ZIP", { skip: !hasZipTools }, (t) => {
  const workflow = path.join(__dirname, "..", ".github", "workflows", "build-and-deploy-website.yml");
  const workflowJson = execFileSync(python, [
    "-c", "import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))", workflow,
  ], { encoding: "utf8" });
  const steps = JSON.parse(workflowJson).jobs.deploy.steps;
  const extract = steps.find((step) => step.name === "Extract new bundle").run;

  for (const [previous, incoming, expected] of [
    ["old", "new", "new"],
    ["old", null, "old"],
    ["old", "", "old"],
    ["", null, null],
    [null, null, null],
  ]) {
    const cwd = makeRepo(t, { "News.xml": previous });
    const bash = (command) => execFileSync("bash", ["-e", "-c", command], { cwd, encoding: "utf8", stdio: "pipe" });
    commit(cwd);
    // The deploy job removes the old site before downloading the new bundle.
    writeFiles(cwd, { "News.xml": null, "site/index.html": "new page", "site/News.xml": incoming });
    bash("zip -qrm bundle.zip site");

    if (expected === null) {
      assert.throws(() => bash(extract), "deployment should stop without a usable feed");
      continue;
    }
    bash(extract);
    assert.equal(fs.readFileSync(path.join(cwd, "index.html"), "utf8"), "new page");
    assert.equal(fs.readFileSync(path.join(cwd, "News.xml"), "utf8"), expected);
    assert.equal(bash("unzip -p bundle.zip site/News.xml"), expected);
  }
});

test("the alphabetical index includes only Markdown files", (t) => {
  const root = makeRepo(t, { "cheatsheets/Example.md": "# Example", "cheatsheets/notes.txt": "Notes" });
  fs.writeFileSync(path.join(root, "cheatsheets", ".DS_Store"), Buffer.from([0xff, 0xfe]));
  const cwd = path.join(root, "scripts");
  fs.mkdirSync(cwd);
  execFileSync(python, [path.join(__dirname, "..", "scripts", "Update_CheatSheets_Index.py")], { cwd });
  const index = fs.readFileSync(path.join(root, "Index.md"), "utf8");
  assert.ok(index.includes("**1** cheat sheets available."));
  assert.ok(index.includes("[Example](cheatsheets/Example.md)"));
});
