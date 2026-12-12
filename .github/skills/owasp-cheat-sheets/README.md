# OWASP Cheat Sheet Series skill

A skill that makes an AI coding assistant answer security questions from the
current OWASP Cheat Sheet Series and cite the sheet and section it used. The
instructions are in [SKILL.md](SKILL.md). It has no code and no dependencies.

## Supported assistants

**Claude Code only.** This is the only assistant it has been tested with
(version 2.1.332). It may work in other tools that read `SKILL.md` files, but
that is unverified, so no other assistant is listed.

## Install

Copy the `owasp-cheat-sheets` folder into a Claude Code skills directory:

- Personal, for every project: `~/.claude/skills/owasp-cheat-sheets/`
- One project only: `<project>/.claude/skills/owasp-cheat-sheets/`

Only `SKILL.md` is required. Restart Claude Code if it was already running.
The skill needs a way to read the series: either run Claude Code inside a clone
of this repository, or allow it to fetch `raw.githubusercontent.com` and
`cheatsheetseries.owasp.org`.

## Use

Ask a security question in plain words, for example "How should I protect a
form-based app against CSRF?". Claude loads the skill when the question
matches its description. To force it, say "use the owasp-cheat-sheets skill".

Expect an answer that links the sheet and section it came from. If a sheet
cannot be fetched, or none covers the topic, the answer says so instead of
filling the gap.

## Source and license

The content the skill reads is the OWASP Cheat Sheet Series, licensed
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The skill
does not copy sheet content; it points the assistant at the published sheets
and asks it to credit them.
