const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const repoRoot = path.resolve(__dirname, "..");
const python =
  process.env.LINK_CHECK_PYTHON || (process.platform === "win32" ? "python" : "python3");
const SHEET = "cheatsheets/Test_Cheat_Sheet.md";
const STEP = "Verify new H2 sections include at least one citation";

function loadCheckScript() {
  const result = spawnSync(
    python,
    ["-c", "import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))", path.join(repoRoot, ".github", "workflows", "citation-check.yml")],
    { encoding: "utf8" },
  );
  assert.equal(result.status, 0, result.stderr);
  const steps = JSON.parse(result.stdout).jobs.citations.steps;
  const step = steps.find((item) => item.name === STEP);
  assert.ok(step, `workflow step "${STEP}" not found`);
  return step.run;
}

// The workflow runs on Ubuntu with bash 5; skip where bash lacks mapfile (macOS bash 3.2).
const bashSupported = spawnSync("bash", ["-c", "type mapfile"], { stdio: "ignore" }).status === 0;

function git(cwd, ...args) {
  const result = spawnSync(
    "git",
    ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", ...args],
    { cwd, encoding: "utf8" },
  );
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

// Commits `before`, then `after` on top of it, and runs the workflow check on the diff.
function runCheck(t, before, after) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "citation-check-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  git(dir, "init", "-q");
  fs.mkdirSync(path.join(dir, "cheatsheets"));
  fs.writeFileSync(path.join(dir, SHEET), before);
  git(dir, "add", ".");
  git(dir, "commit", "-q", "-m", "base");
  const base = git(dir, "rev-parse", "HEAD");
  fs.writeFileSync(path.join(dir, SHEET), after);
  git(dir, "commit", "-q", "-am", "head");
  const head = git(dir, "rev-parse", "HEAD");
  return spawnSync("bash", ["-c", loadCheckScript()], {
    cwd: dir,
    encoding: "utf8",
    env: { ...process.env, BASE_SHA: base, HEAD_SHA: head },
  });
}

const fence = "```";
const base = [
  "# Test Cheat Sheet",
  "",
  "## Introduction",
  "",
  "Text with a [source](https://example.org/intro).",
  "",
  "## Example",
  "",
  `${fence}ruby`,
  "## Create",
  "Project.create!(:name => 'owasp')",
  fence,
  "",
  "~~~bash",
  "## Build",
  "make",
  "~~~",
  "",
  "## References",
  "",
  "- [Reference](https://example.org/ref)",
  "",
].join("\n");

const addSection = (section) => base.replace("## References", `${section}\n\n## References`);

test("a new H2 with an inline citation passes", { skip: !bashSupported }, (t) => {
  const run = runCheck(t, base, addSection("## New Section\n\nSee [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110)."));
  assert.equal(run.status, 0, run.stdout + run.stderr);
});

test("a new H2 without an inline citation fails", { skip: !bashSupported }, (t) => {
  const run = runCheck(t, base, addSection("## New Section\n\nNo source here."));
  assert.equal(run.status, 1, run.stdout + run.stderr);
  assert.match(run.stdout, /New H2 section '## New Section' contains no inline citation/);
});

test("editing a '## ' comment inside a fenced code block is not a new H2", { skip: !bashSupported }, (t) => {
  const after = base.replace("## Create\n", "## Create a record\n").replace("## Build\n", "## Build the project\n");
  const run = runCheck(t, base, after);
  assert.equal(run.status, 0, run.stdout + run.stderr);
});

test("a '## ' comment in a fenced code block does not end the section early", { skip: !bashSupported }, (t) => {
  const section = [
    "## New Section",
    "",
    `${fence}bash`,
    "## Run the migration",
    "./migrate.sh",
    fence,
    "",
    "See [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110).",
  ].join("\n");
  const run = runCheck(t, base, addSection(section));
  assert.equal(run.status, 0, run.stdout + run.stderr);
});

test("fenced code blocks are recognized in files with CRLF line endings", { skip: !bashSupported }, (t) => {
  const crlf = (text) => text.replace(/\n/g, "\r\n");
  const section = "## New Section\n\nSee [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110).";
  const run = runCheck(t, crlf(base), crlf(addSection(section)));
  assert.equal(run.status, 0, run.stdout + run.stderr);
});

test("a new uncited H2 matching an earlier code comment still fails", { skip: !bashSupported }, (t) => {
  const run = runCheck(t, base, addSection("## Create\n\nNo source here."));
  assert.equal(run.status, 1, run.stdout + run.stderr);
  assert.match(run.stdout, /New H2 section '## Create' contains no inline citation/);
});
