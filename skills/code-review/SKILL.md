---
name: code-review
description: "Review committed changes in a branch, PR, or Git commit range along two axes: repository standards and the originating spec. Use parallel read-only reviewers when authorized. Route staged and working-tree reviews to code-quality-gate."
---

Two-axis review of a pinned committed diff:

- **Standards**: does the code conform to this repo's documented coding standards?
- **Spec**: does the code faithfully implement the originating issue / spec?

Review both axes independently when authorized and supported. When delegation is unavailable, review both axes directly and label the result as direct. When a quality gate requires an independent review, report the missing evidence.

Use the project's configured tracker if available. A PR description, supplied brief, or local spec can provide the requirements. When no spec is available, record that gap. For staged and working-tree changes, follow [code-quality-gate](../code-quality-gate/SKILL.md) with the same two review axes and a frozen candidate.

## Process

### 1. Pin the fixed point

Use the actual PR target or the comparison base supplied by the user. Resolve that ref and the candidate ref to full commit SHAs. Resolve the merge base between those SHAs and record all three. Ask for a base if the repository, PR, and brief establish none.

Capture `git --no-replace-objects diff <merge-base-sha> <candidate-sha> --` and `git --no-replace-objects log --oneline <merge-base-sha>..<candidate-sha>`. Read both sides from those objects or detached snapshots with replacement refs disabled. Use unrelated working-tree changes as supplementary context only when the review scope permits it.

Confirm the refs resolve and the diff contains the requested changes before handing it to a reviewer. Stop on a bad ref or scope mismatch.

### 2. Identify the spec source

Look for the originating spec, in this order:

1. Issue references in the commit messages (`#123`, `Closes #45`, GitLab `!67`, etc.), fetched via the workflow in the tracker doc.
2. A path the user passed as an argument.
3. A spec file under `docs/`, `specs/`, or `.scratch/` matching the branch name or feature.
4. If nothing is found and the requirement matters to readiness, request the missing spec. Otherwise report "no spec available" and use the evidence already supplied.

### 3. Identify the standards sources

Search the repo for every file that documents how code should be written. When `CODING_STANDARDS.md` or `CONTRIBUTING.md` exists, it must be on the list.

On top of whatever the repo documents, the Standards axis always carries the **smell baseline** below: a fixed set of Fowler code smells (_Refactoring_, ch.3) that applies even when a repo documents nothing. Two rules bind it:

- **The repo overrides.** A documented repo standard always wins; where it endorses something the baseline would flag, suppress the smell.
- **Always a judgement call.** Each smell is a labelled heuristic ("possible Feature Envy"), never a hard violation. Like any standard here, skip anything tooling already enforces.

Each smell reads *what it is* → *how to fix*; match it against the diff:

- **Mysterious Name**: a function, variable, or type whose name doesn't reveal what it does or holds. → rename it; if no honest name comes, the design's murky.
- **Duplicated Code**: the same logic shape appears in more than one hunk or file in the change. → extract the shared shape, call it from both.
- **Feature Envy**: a method that reaches into another object's data more than its own. → move the method onto the data it envies.
- **Data Clumps**: the same few fields or params keep travelling together (a type wanting to be born). → bundle them into one type, pass that.
- **Primitive Obsession**: a primitive or string standing in for a domain concept that deserves its own type. → give the concept its own small type.
- **Repeated Switches**: the same `switch`/`if`-cascade on the same type recurs across the change. → replace with polymorphism, or one map both sites share.
- **Shotgun Surgery**: one logical change forces scattered edits across many files in the diff. → gather what changes together into one module.
- **Divergent Change**: one file or module is edited for several unrelated reasons. → split so each module changes for one reason.
- **Speculative Generality**: abstraction, parameters, or hooks added for needs the spec doesn't have. → delete it; inline back until a real need shows.
- **Message Chains**: long `a.b().c().d()` navigation the caller shouldn't depend on. → hide the walk behind one method on the first object.
- **Middle Man**: a class or function that mostly just delegates onward. → cut it, call the real target direct.
- **Refused Bequest**: a subclass or implementer that ignores or overrides most of what it inherits. → drop the inheritance, use composition.

### 4. Review both axes

When delegation is authorized, give both read-only reviewers the same full SHAs and diff. Size their output budgets to the diff. Keep every material finding and note any unread path or truncated output. Split the diff by behavior and collect missing material findings before declaring completion.

**Standards sub-agent prompt** should include:

- The full diff command and commit list.
- The list of standards-source files you found in step 3, **plus the smell baseline from step 3** pasted in full (the sub-agent has no other access to it).
- The brief: "Report documented standards violations with the relevant rule and changed lines. Report meaningful smells as judgments, with a concrete maintenance cost. Apply repository standards first. Skip diagnostics the configured tools already cover."

**Spec sub-agent prompt** should include:

- The diff command and commit list.
- The path or fetched contents of the spec.
- The brief: "Report unmet or partially met requirements, added behavior outside the request, and incorrect implementations. Cite the requirement and the relevant source for each finding."

If the spec is missing, skip the Spec sub-agent and note this in the final report.

### 5. Aggregate

Present the two reports under `## Standards` and `## Spec` headings, verbatim or lightly cleaned. Do **not** merge or rerank findings, because the two axes are deliberately separate (see _Why two axes_).

End with a one-line summary: total findings per axis, and the worst issue _within each axis_ (if any). Don't pick a single winner across axes: that's the reranking the separation exists to prevent.

## Why two axes

A change can pass one axis and fail the other:

- Code that follows every standard but implements the wrong thing → **Standards pass, Spec fail.**
- Code that does exactly what the issue asked but breaks the project's conventions → **Spec pass, Standards fail.**

Reporting them separately stops one axis from masking the other.
