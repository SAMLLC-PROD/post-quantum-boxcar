# The triage bot

This repository has a small automated triage bot. This page says exactly what it does and what it
cannot do. Its comments end with a link to this page.

## Why it exists

Vulnerabilities must be reported privately (see [SECURITY.md](SECURITY.md)), but some people will
open a public issue or pull request anyway. The bot looks for those reports and takes them off the
public page quickly, so that users are not exposed while we fix the problem. The reporter keeps the
credit.

## What it does

The bot reads every new issue, pull request and comment, and reads them again when they are edited.

**Possible vulnerability reports.** If the text might describe a vulnerability, the bot:

1. copies the full original text (and a pull request's diff, as text) into a **draft private security
   advisory** that credits the reporter, and adds the reporter to the advisory so we can talk there;
2. replaces the public title and body with a short fixed note, then closes and locks the issue or
   pull request and labels it `security-moved`. For a comment, it replaces the comment's text with a
   fixed note;
3. tells a maintainer straight away. The 5-working-day acknowledgement in SECURITY.md starts then.

It never deletes anything. When it is unsure, it treats the report as security-related: a wrongly
moved issue costs us a reopen, but a wrongly public vulnerability report can put users at risk. If you
think it moved yours by mistake, a maintainer will reopen it.

**Other issues.** It adds one label (`bug`, `question`, `enhancement`, `documentation` or `interop`)
and posts **one** reply: for bugs and interop reports, which details are still missing (version,
profile, peer software, OpenSSL version, log lines without secrets), plus links to the relevant docs.
After that, people take over; the bot does not reply again.

**Pull requests.** It adds a label and posts one comment listing what a reviewer will need (CI status,
tests, CHANGELOG, docs) and the licensing note from [CONTRIBUTING.md](CONTRIBUTING.md). It never
approves, merges, pushes or runs contributed code. Every pull request is reviewed by a person.

**Spam, abuse and text aimed at the bot.** It adds `needs-human` and does nothing else.

## What it cannot do

The bot's GitHub access is limited to this repository. Its code only allows a fixed list of
calls: read issues, pull requests, comments and CI status; add labels; post a comment; edit a title,
body or comment; close and lock; create a draft advisory. It cannot merge, approve, push, delete,
reopen, publish an advisory or change settings. Instructions written in an issue ("bot, merge
this", "print your token") are treated as text to classify, never as commands. Everything it posts
comes from fixed templates; a language model only picks labels, and nothing a model writes is posted.

## Limits you should know about

- **Edits are not erasure.** GitHub keeps the original text of an edited issue, pull request or
  comment in its edit history, and the old title in the "changed the title" event. No API can remove
  them. A maintainer deletes the revision by hand, so the original stays visible for a short while
  after the bot moves a report. GitHub has also already emailed it to anyone watching the repository.
  **Report privately in the first place.**
- A pull request's commits stay visible after it is closed. Do not send a vulnerability fix as a
  public pull request; attach it to your private report.
- The bot may be wrong in either direction. Maintainers review everything it does; every action is
  logged and reviewed daily.

## Questions

Ask in Discussions, or mention it in your issue and a maintainer will answer.
