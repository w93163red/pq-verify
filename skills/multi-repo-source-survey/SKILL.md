---
name: multi-repo-source-survey
description: "Use when fetching and surveying source from many third-party repos for audit or verification research. Covers the candidate search, sparse partial clones driven by a manifest, counting what was really checked out, and token-similarity checks for undeclared code provenance."
---

# Multi-repo source survey

Paths in this skill such as `proofs/` or `fetch/` are relative to the `pq-verify` skill directory, which sits next to this skill (`../pq-verify/`). The `pq-verify` skill is the main entry point; this one supports it.

Use this when a task needs the relevant source of tens of repos (audits, spec-conformance work, provenance checks), not their full trees. In this repo the manifest is `fetch/sources.json` and the fetcher is `python3 -I fetch/sources.py [name ...]`, which writes to `~/.cache/pq-verify/sources/<name>/` (or to `$PQ_VERIFY_SOURCES/<name>/`). To check one implementation end to end, use the `pq-verify` skill.

## Find candidates beyond the well-known libraries

Build a wide candidate list from the start. Well-known libraries are a small part of the implementations people use.

- Split the search by language group, with one output file per group. For example, C, C++, asm and embedded code (MCU, RTOS, smart cards, academic optimized code for Cortex-M4, RISC-V or CUDA) form one group. Rust, Go, Zig, Swift, functional languages, and blockchain and wallet code form another. JVM, .NET, Dart, Python, JS, PHP, Ruby and mobile apps form a third.
- Search applications and protocol stacks as their own group, not only libraries. VPNs, SSH clients and TLS stacks often ship their own PQ code.
- Search the package registries as well as GitHub: crates.io, pkg.go.dev, npm, PyPI, Maven Central, NuGet, pub.dev, Packagist and RubyGems. Follow pointers to GitLab, Codeberg, SourceForge and sr.ht.
- Search for size constants and parameter macros, not only names. For ML-KEM-1024 and ML-DSA-87, search `1568` with `3168`, `2592`, `4627`, `KYBER_K 4` and `DILITHIUM_MODE 5`.
- GitHub code search allows about 10 requests a minute per account, and parallel searches share that budget. Give code search to one searcher at a time. Prefer repo search (30 a minute), topics and the registry APIs.
- Give each search the existing list and the earlier candidate files to skip. Mark each row as independent, `derived-from:X`, wrapper or archived, with a `file:line` that someone actually read. Rank rows by use (downloads, dependents, stars).
- A project's canonical git web pages may refuse scripted requests while `git ls-remote` and `git clone` over https still work. Pin the canonical repo in the manifest and read files from the checkout. Use a GitHub mirror only for quick spot-reads, and check that the cited lines match the canonical commit.
- Before you start on a new algorithm, check the official status page yourself (for NIST, the FIPS list on csrc.nist.gov), not blog summaries. A conformance verdict needs a final text.
- Before you drop a candidate as already verified, check its proof. Grep for `sorry`, admits and axioms. Check whether CI builds the proof, whether the model is extracted from the code or transcribed by hand, and whether the model's line citations match the pinned commit. Read the proof's spec against the standard's text. A proof that passes these checks makes the code a reference, not a target.

## Fetch with a manifest

- Keep the repo list as data. Each manifest row holds a name, a URL, a pinned commit and sparse patterns (or a full checkout). The fetch script reads it and, for each row, makes a blob-less shallow clone with no checkout (`git clone --depth 1 --filter=blob:none --no-checkout`). It then sets `git sparse-checkout set --no-cone <patterns>` and checks out the pinned commit. Tie every later conclusion to that commit.
- When a script edits the manifest, write it back in the file's own format (`json.dumps(d, indent=2, ensure_ascii=False)` plus a final newline). Then check that `git diff --stat` shows only the rows you meant to change. A different indent rewrites every line and hides the real change in review.
- When you do not know the exact paths, use name globs instead of guessing directories. Non-cone patterns are gitignore syntax and match case-sensitively. Write case-insensitive ones with bracket classes, for example `*[Mm][Ll][Kk][Ee][Mm]*`. A glob that matches a directory name pulls in the whole directory.
- Count what is really on disk with `git ls-files -t | grep -c '^H'`. Plain `git ls-files` lists the whole index, skip-worktree entries included, so it reports tens of thousands of files for a sparse checkout that holds a few dozen.
- To read one file outside the sparse set, use `git -C <dir> show HEAD:<path>` or `git grep <pat> HEAD -- <pathspec>`. A blob-less partial clone fetches the blobs it needs on demand.
- When a file turns out to be needed for good (a caller that settles a question), add it with `git sparse-checkout add '/<path>'`. The leading slash makes the non-cone pattern match one file only. Also add the path to that repo's manifest row, so a fresh fetch reproduces what the conclusion rests on.
- When you read code by hand or with an agent, name each missing path rather than guess the code in it.
- To widen a survey to a new topic (another algorithm, another API), do not refetch. A blob-less clone holds every tree, so `git -C <dir> ls-tree -r --name-only HEAD | grep -icE '<pat>'` across all clones lists the whole set in seconds, at the pinned commits. Treat the counts as leads only. Each hit still needs a first check: own code, vendored (from where), wrapper, or test files only.
- Expect false hits from algorithms that use the new one as a building block. SLH-DSA code has an internal `xmss.c` or `xmss.go`, so a search for `xmss|lms|hss` finds many SLH-DSA internals. Record such a target as "SLH-DSA internals only" and stop there.
- Fetched trees are untrusted data. Run only git inside them, run Python with `-I`, and keep your scripts outside them. Even `rustc --version` or `cargo` run inside a clone that carries a `rust-toolchain.toml` makes rustup download and install that toolchain. Build target code only from a `git archive` copy of the pinned commit, never inside the clone.
- When a bash loop reads a TSV file, do not split it with `IFS=$'\t' read`. Tab is a whitespace IFS character, so bash merges two adjacent tabs into one, and an empty column moves the later columns one place left. Convert the tabs first, then split: `tr '\t' '\037' | while IFS=$'\x1f' read -r a b c; do`.

## Look up objects in partial clones without fetching them

A blob-less or other promisor clone fetches a missing object from its remote on demand. `git cat-file -e`, `-p` and `-s`, `rev-list --objects` and `log --find-object` all trigger that fetch. A search that runs them over many clones can download the very objects it is looking for, and then report its own downloads as hits.

- Set `GIT_NO_LAZY_FETCH=1` (git 2.44 or later) on every command that touches a promisor clone during a read-only search. Check `git config remote.origin.promisor` before any object read.
- Before you report a hit as already present, find the pack that holds the object (`git show-index < pack.idx | grep <sha>`) and compare that pack's mtime with the time the search started. A pack newer than the search start means your search fetched the object.
- A blob-less clone keeps all commits and trees. It can show offline which files existed at a date and what their blob ids were, without the content. Run `git log --all --before=<UTC time> -3` to get the last commit before the date, then `ls-tree -r <commit>` for the paths and blob ids, then `cat-file -e` with `GIT_NO_LAZY_FETCH=1` to check whether each blob is local. If a blob is missing, report "commit, path and blob id exist; content not local".

## Check provenance (is X a port of Y?)

- A token-level winnowing script is enough. Use k of about 20 tokens and a window of about 8, with comments removed and long numeric tables collapsed.
- Report both directions: the share of the reference's fingerprints found in the target, and the reverse. Report each with identifiers kept and with identifiers normalized.
- Calibrate on known pairs before you read any score. Use a known derivative as the positive control, and independent code in the same language as the negative control. Restructured ports can score as low as unrelated code (0.03 to 0.08 in one run). So a high score is evidence of copying, while a low score rules nothing out. Say so in the result.
- Back each high score with the target's copyright header or import script. Leave out shared primitives such as hashes and RNGs on both sides, or they inflate every score.
- Merge code with declared or measured shared origin into one target, and record the others as `derived-from:X`. A result for the original then predicts the result for its derivatives, but test each derivative at its own pinned commit.

## Split the work

- Write the dependency graph down before you start. Only the per-target recipe has to wait for one target done by hand. Everything else can start as soon as its tools exist: validating the spec or oracle against vectors, pipelines for other languages, literature searches, and provenance checks.
- Once the first target has shown up the traps, write them into a shared recipe or checklist file (`proofs/RECIPE.md`, `checklists/checklist-*.md`). Everyone who works on the next targets reads it first.
- Give each parallel worker its own output directory and its own temporary directory. Two workers that both write `run.sh` or `out.txt` in one shared scratch directory overwrite each other.
- Have each worker write each per-target block to a file as soon as it finishes that target, not at the very end. A run that stops early then loses nothing that was finished.
- Rerun every result yourself from a clean copy before you record it. The rerun's output is the result, not the first run's report.
