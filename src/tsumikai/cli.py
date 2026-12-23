"""tsumikai command line.

Exit codes of `check`: 0 green, 1 red, 2 amber, 3 no verdict (the run could not establish a
trustworthy decision). --advisory turns a completed green/amber/red decision into exit 0; it never
hides exit 3, and the report and JSON always carry the real verdict."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys

import yaml

from . import __version__, engine, provenance, report, validate
from .config import DATA, DIR
from .engine import RunError
from .trees import DirTree, GitTree, git, is_git

EXIT = {"green": 0, "red": 1, "amber": 2}
EXIT_ERROR = 3


def _trees(a, default_full: bool = False):
    repo = os.path.abspath(a.repo)
    if not os.path.isdir(repo):
        raise RunError(f"--repo {a.repo} is not a directory")
    head = GitTree(repo, a.head) if a.head else DirTree(repo)
    sha = a.revision or ""
    if not sha and is_git(repo):
        try:
            sha = git(repo, "rev-parse", a.head or "HEAD").decode().strip()
            if not a.head and git(repo, "status", "--porcelain", "--untracked-files=no").strip():
                sha += "+uncommitted"
        except subprocess.CalledProcessError:
            sha = ""
    if a.full:
        return head, None, sha
    if a.base_dir:
        if not os.path.isdir(a.base_dir):
            raise RunError(f"--base-dir {a.base_dir} is not a directory")
        return head, DirTree(a.base_dir), sha
    ref, source = (a.base, "--base") if a.base else detect_base(os.environ)
    if not ref:
        if default_full:
            return head, None, sha
        raise RunError("could not tell what to compare against. Pass --base <ref>, --base-dir <dir> or "
                       "--full, or set TSUMIKAI_BASE."
                       + (" CircleCI does not tell a job its pull request's target branch: set TSUMIKAI_BASE "
                          "to the default branch, for example origin/main." if os.environ.get("CIRCLECI") else ""))
    if not a.base:
        print(f"tsumikai: comparing against {ref} (from {source})", file=sys.stderr)
    try:
        # the merge base, so unrelated changes on the target branch are not attributed to this change
        mb = git(repo, "merge-base", ref, a.head or "HEAD").decode().strip()
    except (subprocess.CalledProcessError, OSError) as e:
        raise RunError(f"the comparison base `{ref}` (from {source}) could not be resolved in this checkout. "
                       "Fetch the target branch with enough history (a shallow clone has no merge base); an "
                       "unresolved base is not an empty diff.") from e
    return head, GitTree(repo, mb), sha


def detect_base(env) -> tuple:
    """The change's target, from whichever CI system is running. Works anywhere via TSUMIKAI_BASE."""
    branch = lambda b: "origin/" + b.removeprefix("refs/heads/")  # noqa: E731
    for var, conv in (
            ("TSUMIKAI_BASE", str),
            ("CI_MERGE_REQUEST_DIFF_BASE_SHA", str),             # GitLab
            ("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", branch),     # GitLab
            ("GITHUB_BASE_REF", branch),                         # GitHub Actions
            ("SYSTEM_PULLREQUEST_TARGETBRANCH", branch),         # Azure Pipelines
            ("BITBUCKET_PR_DESTINATION_BRANCH", branch),         # Bitbucket Pipelines
            ("CHANGE_TARGET", branch),                           # Jenkins multibranch
            ("BUILDKITE_PULL_REQUEST_BASE_BRANCH", branch),      # Buildkite
            ("DRONE_TARGET_BRANCH", branch),                     # Drone
            ("CI_COMMIT_TARGET_BRANCH", branch),                 # Woodpecker
    ):
        if env.get(var):
            return conv(env[var]), var
    return None, None


def _run(a, default_full: bool = False):
    head, base, sha = _trees(a, default_full)
    today = dt.date.fromisoformat(a.today) if getattr(a, "today", None) else dt.date.today()
    g = lambda name: getattr(a, name, None)  # noqa: E731
    cfg = engine.load_config(head, base, today, g("environment"), g("inputs_approved_by"))
    errors, warnings = validate.check(cfg)
    if errors:
        raise RunError(f"the gate inputs read from the {cfg.inputs_source} are invalid, so no decision can be "
                       "trusted: " + "; ".join(validate.fmt(errors)) + ". Run `tsumikai validate`.")
    r = engine.run(head, base, cfg, head_sha=sha, junit_paths=g("junit"), plan_path=g("tf_plan"),
                   base_plan_path=g("base_tf_plan"), sarif_paths=g("findings"), hypotheses_path=g("hypotheses"),
                   reviewed_by=g("reviewed_by"), manifest_paths=g("evidence_manifest"),
                   provider=_provider(cfg.policy, g("provenance_provider") or "auto",
                                      g("evidence_manifest")))
    r["notes"] += [f"Input warning: {w}" for w in validate.fmt(warnings)]
    skipped = _untracked(head)
    r["untracked"] = skipped
    if skipped:
        r["notes"].append(f"{len(skipped)} untracked file(s) were not evaluated ({', '.join(skipped[:5])}"
                          + ("…" if len(skipped) > 5 else "") + "). Stage them with `git add` to include them.")
    return r, cfg


def _provider(policy: dict, choice: str, manifests=None):
    """The CI provider that can confirm where evidence came from, or None outside a supported CI."""
    p = policy["evidence"]["provenance"]
    if p["mode"] in ("off", False):
        return None
    try:
        found = provenance.provider_from_env(os.environ, choice, p.get("repository"))
    except provenance.ProviderError as e:
        raise RunError(f"evidence provenance could not be checked: {e}") from e
    if found is None and manifests and p["mode"] == "require" and choice != "none" \
            and os.environ.get("GITHUB_ACTIONS") == "true":
        raise RunError("evidence provenance could not be checked: policy requires verified evidence, but this "
                       "GitHub Actions job has no token to ask GitHub with. Use the Action's "
                       "`evidence-manifest` input, or set GITHUB_TOKEN, and give the job "
                       "`permissions: actions: read`.")
    return found


def cmd_evidence_manifest(a) -> int:
    """Run in the job that produces evidence, after the tests, also when they fail."""
    files = ([(p, "junit") for p in a.junit or []] + [(p, "sarif") for p in a.findings or []]
             + [(p, "hypotheses") for p in a.hypotheses or []])
    if not files:
        print("tsumikai evidence manifest: name at least one --junit, --findings or --hypotheses file",
              file=sys.stderr)
        return 2
    m, warnings = provenance.build_manifest(
        files, os.environ, repository_id=a.repository, revision=a.revision, workflow_id=a.workflow,
        job_id=a.job, run_id=a.run_id, run_attempt=a.run_attempt, artifact=a.artifact,
        environment=a.environment, producer=a.producer, producer_version=a.producer_version,
        completion_status=a.status)
    if not m["revision"] and is_git("."):
        m["revision"] = git(".", "rev-parse", "HEAD").decode().strip()
    for w in warnings:
        print(f"tsumikai: {w}", file=sys.stderr)
    with open(a.out, "w") as f:
        json.dump(m, f, indent=2)
        f.write("\n")
    print(f"wrote {a.out}: {len(m['subjects'])} file(s), job `{m['job_id']}` of {m['workflow_id']} "
          f"({m['provider']}), production {m['completion_status']}")
    return 0


def cmd_evidence_verify(a) -> int:
    """Check evidence files against their manifests without running the gate. Exit 0 when every file is
    verified, 1 when any is not, 3 when the CI provider could not be asked."""
    policy_file = os.path.join(a.repo, DIR, "policy.yaml")
    try:
        raw = (yaml.safe_load(open(policy_file)) or {}) if os.path.isfile(policy_file) else {}
    except (OSError, yaml.YAMLError) as e:
        print(f"tsumikai: {policy_file} could not be read ({e})", file=sys.stderr)
        return EXIT_ERROR
    p = {"mode": "require", "repository": None, "producers": [], "max_age_hours": 24,
         **(((raw.get("evidence") or {}).get("provenance")) or {})}
    hp = {"producers": [], **(((raw.get("evidence") or {}).get("hypotheses")) or {})}
    if a.repository:
        p["repository"] = a.repository
    if a.workflow:
        p["producers"] = hp["producers"] = [{"workflow": a.workflow, "jobs": a.job or []}]
    if a.max_age_hours is not None:
        p["max_age_hours"] = a.max_age_hours
    sha = a.revision or ""
    if not sha and is_git(a.repo):
        sha = git(a.repo, "rev-parse", "HEAD").decode().strip()
    files = [(f, "junit") for f in a.junit or []] + [(f, "sarif") for f in a.findings or []]
    hyp_files = [(f, "hypotheses") for f in a.hypotheses or []]
    try:
        provider = provenance.provider_from_env(os.environ, a.provenance_provider, p.get("repository"))
        policy = {"evidence": {"provenance": p, "hypotheses": hp}}
        repo = getattr(provider, "repository", None)
        ev_manifests, hyp_manifests = provenance.split_manifests(a.manifest)
        section = provenance.assess(files, ev_manifests, provenance.Expected.from_policy(
            policy, sha, a.environment, None, repo), provider)
        if hyp_files or hyp_manifests:
            h = provenance.assess(hyp_files, hyp_manifests, provenance.Expected.for_hypotheses(
                policy, sha, a.environment, None, repo), provider)
            section["evidence"] += h["evidence"]
            section["manifests"] += [m for m in h["manifests"] if m["path"] not in ev_manifests]
        files += hyp_files
    except (provenance.ProviderError, OSError) as e:
        print(f"⚙ ERROR — evidence provenance could not be checked\n  {e}", file=sys.stderr)
        return EXIT_ERROR
    if a.format == "json":
        print(json.dumps(section, indent=2))
    else:
        print("\n".join(report.provenance_lines({"provenance": section})))
        for m in section["manifests"]:
            if m["state"] in ("unsupported", "ambiguous"):
                print(f"  manifest {m['path']}: {m['reason']}")
    return 0 if files and all(e["state"] == "verified" for e in section["evidence"]) else 1


def _untracked(head) -> list:
    """Untracked source files in a working tree: on disk, but not part of what was evaluated."""
    if not hasattr(head, "untracked"):
        return []
    return [p for p in head.untracked() if p.startswith(DIR + "/") or engine.kind_of(p)]


def _publish(a, r: dict, md: str) -> None:
    if a.report:
        open(a.report, "w").write(md)
    if a.json:
        open(a.json, "w").write(json.dumps(r, indent=2, default=str))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(md)
    if os.environ.get("GITHUB_OUTPUT"):
        open(os.environ["GITHUB_OUTPUT"], "a").write(
            f"execution={r['execution']}\nverdict={r['verdict'] or 'error'}\n"
            f"tm_update_needed={str(bool((r.get('ctm') or {}).get('tm_update_needed'))).lower()}\n")


def cmd_check(a) -> int:
    enforcement = "advisory" if a.advisory else "enforcing"
    try:
        r, cfg = _run(a)
    except Exception as e:  # noqa: BLE001  any failure to evaluate is "no verdict", never a colour
        reason = str(e) if isinstance(e, RunError) else f"internal error: {type(e).__name__}: {e}"
        r = {"tool": "tsumikai", "schema_version": 2, "execution": "error", "verdict": None, "error": reason,
             "enforcement": enforcement, "exit_code": EXIT_ERROR}
        md = report.error(reason)
        _publish(a, r, md)
        print(json.dumps(r, indent=2) if a.format == "json" else md if a.format == "markdown"
              else f"⚙ ERROR — no verdict\n  {reason}", file=sys.stdout if a.format != "console" else sys.stderr)
        return EXIT_ERROR
    code = EXIT[r["verdict"]]
    if a.advisory or (r["verdict"] == "amber" and not cfg.policy["gate"]["amber_blocks"]):
        code = 0
    r["enforcement"], r["exit_code"] = enforcement, code
    md = report.markdown(r)
    _publish(a, r, md)
    print(md if a.format == "markdown" else json.dumps(r, indent=2, default=str) if a.format == "json"
          else report.console(r))
    return code


def cmd_validate(a) -> int:
    """Check the .tsumikai/ files in the working tree: YAML, keys, values, references, dates."""
    head = DirTree(os.path.abspath(a.repo))
    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    if not any(p.startswith(DIR + "/") for p in head.files()):
        print(f"no {DIR}/ directory in {a.repo} (in a git repository only tracked files are read). "
              "Run `tsumikai init`.")
        return 1
    try:
        cfg = engine.load_config(head, None, today, None)
        errors, warnings = validate.check(cfg)
        r = engine.run(head, None, cfg)
    except RunError as e:
        print(f"error: {e}")
        return 1
    known = {t["fingerprint"] for t in r["threats"]}
    for e in cfg.exceptions:
        if e.get("fingerprint") and validate.FP.match(str(e["fingerprint"])) and e["fingerprint"] not in known:
            warnings.append((f"{DIR}/exceptions.yaml", e["fingerprint"], "matches no threat in this revision (stale?)"))
    for d in cfg.baseline_raw:
        if isinstance(d, dict) and d.get("fingerprint") in cfg.baseline and d["fingerprint"] not in known:
            warnings.append((f"{DIR}/baseline.yaml", d["fingerprint"], "matches no threat in this revision (fixed? regenerate the baseline)"))
    ids = {m["id"] for m in r["model_diff"]}
    for b in r["bindings"]:
        if b["control"] not in cfg.catalog["controls"]:
            errors.append((b["where"], b["test"], f"bound to `{b['control']}`, which is not a control in the catalogue"))
        if b["target"] not in ids:
            warnings.append((b["where"], b["test"], f"bound to `{b['target']}`, which is not an element tsumikai extracted"))
    for line in validate.fmt(errors):
        print(f"error:   {line}")
    for line in validate.fmt(warnings):
        print(f"warning: {line}")
    print(f"{len(errors)} error(s), {len(warnings)} warning(s). "
          + ("`tsumikai check` will refuse to give a verdict until the errors are fixed." if errors else "Inputs are usable."))
    return 1 if errors else 0


def cmd_explain(a) -> int:
    """Why one threat was raised, what evidence was accepted or rejected, and the smallest thing that clears it."""
    try:
        r, _ = _run(a, default_full=True)
    except RunError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    hits = [t for t in r["threats"] if t["fingerprint"].lower().startswith(a.id.lower())]
    if len(hits) != 1:
        print(f"{'no' if not hits else 'more than one'} threat matches `{a.id}` at this revision. Open threats:")
        for t in r["threats"]:
            if t["disposition"] != "mitigated":
                print(f"  {t['fingerprint']}  {t['disposition']:9} {t['title']}")
        return 1
    print(report.explain(hits[0], r))
    return 0


def cmd_coverage(a) -> int:
    """What was analysed, which controls have which evidence, and what tsumikai could not see."""
    try:
        r, _ = _run(a, default_full=True)
    except RunError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(report.coverage(r))
    return 0


def cmd_architecture(a) -> int:
    """Show the cross-component architecture impact of a change (or the whole repository with --full)."""
    try:
        r, _ = _run(a, default_full=True)
    except RunError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(r["architecture"], indent=2) if getattr(a, "format", None) == "json"
          else report.architecture(r))
    return 0


def cmd_impact(a) -> int:
    """What the change affects: routes edited, routes reached through changed code, and control evidence."""
    try:
        r, _ = _run(a)
    except RunError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(r["impact"], indent=2) if a.format == "json" else report.impact(r))
    return 0


def cmd_doctor(a) -> int:
    """Is this repository ready for tsumikai, and what will it not see? Never gates; exits 1 on a problem."""
    repo = os.path.abspath(a.repo)
    problems = 0

    def line(state, text):
        nonlocal problems
        problems += state == "FAIL"
        print(f"  [{state:4}] {text}")

    print(f"tsumikai {__version__} on Python {sys.version.split()[0]}\n\nRepository: {repo}")
    if not os.path.isdir(repo):
        line("FAIL", "not a directory")
        return 1
    if is_git(repo):
        line("ok", "git repository")
        try:
            shallow = git(repo, "rev-parse", "--is-shallow-repository").decode().strip() == "true"
        except (subprocess.CalledProcessError, OSError):
            shallow = False
        line("FAIL" if shallow else "ok", "shallow clone: the merge base may be unreachable; fetch full history"
             if shallow else "full history available")
        ref, source = detect_base(os.environ)
        line("ok" if ref else "warn", f"comparison target: {ref} (from {source})" if ref else
             "no comparison target detected here; pass --base, or set TSUMIKAI_BASE (CI systems set their own)")
    else:
        line("warn", "not a git repository: use --full or --base-dir; change reviews need git")
    head = DirTree(repo)
    skipped = _untracked(head)
    if skipped:
        line("warn", f"{len(skipped)} untracked source file(s) will not be evaluated: {', '.join(skipped[:5])}")

    print("\nGate inputs")
    if not any(p.startswith(DIR + "/") for p in head.files()):
        line("FAIL", f"no tracked {DIR}/ directory: run `tsumikai init`, fill in model.yaml, and `git add {DIR}`")
    try:
        cfg = engine.load_config(head, None, dt.date.today(), None)
        errors, warnings = validate.check(cfg)
        for e in validate.fmt(errors):
            line("FAIL", e)
        for w in validate.fmt(warnings):
            line("warn", w)
        if cfg.has_model and not errors:
            line("ok", f"{DIR}/ is valid ({len(warnings)} warning(s))")
        r = engine.run(head, None, cfg) if not errors else None
    except RunError as e:
        line("FAIL", str(e))
        r = None
    if r is None:
        return 1

    print("\nWhat tsumikai can analyse here")
    for c in r["capabilities"] or [{"component": "nothing", "state": "unknown", "reason": "no routes, Terraform or workflows recognised"}]:
        state = {"supported": "ok", "excluded": "ok", "partial": "warn", "inventory_only": "warn"}.get(c["state"], "FAIL")
        line(state, f"{c['component']}: {report.CAP[c['state']]}. {c['reason']}")

    print("\nEvidence")
    need = sorted({(t["control_id"], t["element_id"]) for t in r["threats"]
                   if (t["control_id"] in cfg.mandatory and t["element_id"].startswith("route:"))
                   or t["element_id"].startswith(("invariant:", "threat:"))})
    bound = {(b["control"], b["target"]) for b in r["bindings"]}
    alts = {(t["control_id"], t["element_id"]): t["alternatives"] for t in r["threats"] if t["alternatives"]}
    missing = [(c, e) for c, e in need if not any((x, e) in bound for x in alts.get((c, e), [c]))]
    line("ok" if not missing else "warn", f"{len(need) - len(missing)} of {len(need)} required control tests are bound"
         + ("" if not missing else "; no test bound for: " + ", ".join(f"{c} on {e.split(':', 1)[1]}" for c, e in missing[:5])
            + ("…" if len(missing) > 5 else "")))
    if not cfg.policy["evidence"]["require_revision"]:
        line("warn", "policy does not require JUnit files to name their revision (evidence.require_revision)")
    mode = cfg.policy["evidence"]["provenance"]["mode"]
    line("ok" if mode == "require" else "warn", f"evidence provenance is `{mode}` (evidence.provenance.mode)"
         + ("" if mode == "require" else ": evidence is accepted without checking which workflow produced it"))
    print(f"\n{problems} problem(s). [FAIL] under 'can analyse' means changes to those files will be amber until "
          "reviewed, not silently passed.")
    return 1 if problems else 0


def _catalogue(repo: str) -> dict:
    """The built-in catalogue plus the controls this repository's model defines (working tree copy)."""
    path = os.path.join(repo, DIR, "model.yaml")
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        text = None
    try:
        return engine.Config(text, None, None, None, dt.date.today()).catalog["controls"]
    except yaml.YAMLError:
        return engine.Config(None, None, None, None, dt.date.today()).catalog["controls"]


def cmd_controls(a) -> int:
    cat = _catalogue(a.repo)
    if not a.id:
        for cid, c in cat.items():
            print(f"{cid:22} {c.get('cwe', ''):8} {c['name']}" + (f"  (defined in {DIR}/model.yaml)" if c.get("custom") else ""))
        return 0
    c = cat.get(a.id.upper())
    if not c:
        print(f"`{a.id}` is not a control. Run `tsumikai controls` for the list.")
        return 1
    how = (f"Defined in {DIR}/model.yaml. Counts only through a passing test bound to it on an invariant or an accepted threat"
           if c.get("custom") else
           f"Recognised in code by the `{c.get('convention', 'n/a')}` convention in {DIR}/model.yaml")
    print(f"{a.id.upper()}  {c['name']}\n  STRIDE: {', '.join(c.get('stride') or []) or 'n/a'}   Weakness: {c.get('cwe', 'n/a')}"
          f"\n  {how}\n"
          f"\nThe control must\n  {c['enforce']}\n\nAcceptance criteria")
    for acc in c["acceptance"]:
        print(f"  - {acc}")
    if c.get("checklist"):
        print(f"\nWhen it applies\n  If {c['checklist']['if']}, then {c['checklist']['then']}.")
    print(f"\nTemporary mitigation\n  {c.get('mitigation', 'n/a')}\n\nResidual risk\n  {c.get('residual', 'n/a')}")
    if c.get("test"):
        print("\nVerification test (template)\n" + "\n".join("  " + ln for ln in c["test"].rstrip().splitlines()))
    return 0


def cmd_hypothesize(a) -> int:
    """Run the scenario agent. It reads the repository with read-only tools; what it reads goes to the API."""
    from . import ai
    try:
        r, _ = _run(a)
        head, base, _ = _trees(a)
    except RunError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    def log(call):
        if a.verbose:
            args = " ".join(f"{k}={v}" for k, v in call["input"].items())
            print(f"  step {call['step']}: {call['tool']} {args}" + ("" if call["ok"] else f"  -> {call['error']}"),
                  file=sys.stderr)

    try:
        hyp, trace = ai.generate(r, head, base, model=a.model, max_steps=a.max_steps, effort=a.effort,
                                 exclude=tuple(a.exclude or ()), log=log, provider=a.provider,
                                 base_url=a.base_url, api_key_env=a.api_key_env)
    except ai.AIError as e:
        print(f"error: tsumikai hypothesize: {e}", file=sys.stderr)
        return EXIT_ERROR
    ai.write(a.out, hyp)
    if a.trace:
        ai.write(a.trace, trace)
    old = trace.get("existing", 0)
    print(f"wrote {a.out}: {len(hyp)} hypothesis(es)"
          + (f", {old} of them about problems the code already had" if old else "") + ". The agent read {len(trace['files_read'])} file(s) in "
          f"{trace['steps']} step(s)" + (f"; {trace['rejected']} scenario(s) were rejected for citing a line "
                                         "it had not read" if trace["rejected"] else "") + ".")
    if trace["stopped"] not in ("finished", "nothing changed"):
        print(f"warning: the agent stopped early ({trace['stopped']}); its review may be incomplete. "
              "Raise --max-steps or narrow the change.", file=sys.stderr)
    print(f"Pass it to `tsumikai check --hypotheses {a.out}`.")
    return 0


def cmd_promote(a) -> int:
    """Write a scenario a reviewer accepted into the model, as an accepted threat."""
    from . import promote
    path = os.path.join(a.repo, DIR, "model.yaml")
    try:
        scenarios = promote.load(a.hypotheses)
        if a.pick is None:
            if not scenarios:
                print(f"{a.hypotheses} holds no scenarios.")
                return 0
            print(f"{len(scenarios)} scenario(s) in {a.hypotheses}:\n")
            for n, h in enumerate(scenarios, 1):
                print(f"  {n}. [{promote._text(h.get('severity') or 'medium', 10)}] {promote._text(h['title'], 120)}"
                      f"\n     on {promote._text(h['element'], 120)}"
                      + (f"\n     {promote._text(h['scenario'], 300)}" if h.get("scenario") else ""))
            print("\nTo accept one: tsumikai promote " + a.hypotheses + " --pick N --control CTL-… --accepted-by WHO")
            return 0
        if not a.control or not a.accepted_by:
            raise RunError("--pick needs --control (the control that answers the threat) and --accepted-by "
                           "(who agreed it is real)")
        if not 1 <= a.pick <= len(scenarios):
            raise RunError(f"--pick {a.pick}: the file holds {len(scenarios)} scenario(s)")
        if not os.path.isfile(path):
            raise RunError(f"{path} does not exist. Run `tsumikai init` first")
        today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
        with open(path) as f:
            text = f.read()
        new, e = promote.promote(text, scenarios[a.pick - 1], a.control, a.accepted_by, today, a.id, a.severity)
    except (RunError, yaml.YAMLError) as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_ERROR
    block = yaml.safe_dump([e], sort_keys=False, allow_unicode=True, width=100)
    if a.dry_run:
        print(f"Would add to {path}:\n\n{block}")
        return 0
    with open(path, "w") as f:
        f.write(new)
    print(f"added {e['id']} to {path}:\n\n{block}\n"
          f"Next:\n"
          f"  1. Write a test that attempts the scenario and asserts it is refused. Bind it to the threat:\n"
          f"       pytest:  @pytest.mark.tsumikai(control=\"{e['control']}\", element=\"threat:{e['id']}\")\n"
          f"       others:  a comment `tsumikai: verifies {e['control']} on threat:{e['id']}` above the test\n"
          f"  2. Commit {DIR}/model.yaml. The threat takes effect once the model's owners have merged it.")
    return 0


def cmd_init(a) -> int:
    dest = os.path.join(a.repo, DIR)
    os.makedirs(dest, exist_ok=True)
    for name in sorted(os.listdir(DATA / "init")):
        target = os.path.join(dest, name)
        if os.path.exists(target):
            print(f"kept    {target}")
        else:
            shutil.copy(DATA / "init" / name, target)
            print(f"created {target}")
    print(f"\nNext: have the service owners fill in {DIR}/model.yaml, add `/{DIR}/ @security-owners` to "
          "CODEOWNERS, then run `tsumikai check --full`.")
    return 0


def cmd_story(a) -> int:
    """Story refinement: turn the catalogue into security acceptance criteria before code exists."""
    cat = yaml.safe_load((DATA / "controls.yaml").read_text())["controls"]
    print("## Security acceptance criteria (continuous threat modelling)\n")
    print("Tick what this story does. Each ticked line becomes an acceptance criterion; tsumikai checks it at PR time.\n")
    for cid, c in cat.items():
        if a.control and cid not in a.control:
            continue
        print(f"- [ ] **If** {c['checklist']['if']}, **then** {c['checklist']['then']}. _({cid})_")
        for acc in c["acceptance"]:
            print(f"    - {acc}")
    print("\nAlso ask: does this story change who can call us, what sensitive data we hold, or where a trust "
          f"boundary sits? If yes, update `{DIR}/model.yaml` in the same PR.")
    return 0


def cmd_baseline(a) -> int:
    """Record today's open threats as owned, dated debt so the gate can focus on what changes."""
    head = DirTree(os.path.abspath(a.repo))
    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    cfg = engine.load_config(head, None, today, None)
    cfg.baseline = {}
    r = engine.run(head, None, cfg, junit_paths=a.junit)
    owner = (cfg.service.get("owners") or ["unassigned"])[0]
    debt = [{"fingerprint": t["fingerprint"], "title": t["title"], "severity": t["severity"], "owner": owner,
             "due": str(today + dt.timedelta(days=cfg.policy["debt_due_days"][t["severity"]]))}
            for t in r["threats"] if t["disposition"] in ("block", "review", "advisory")]
    path = os.path.join(a.repo, DIR, "baseline.yaml")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("# Existing threat-model debt. Each item has an owner and a due date; new changes are gated\n"
                "# against this baseline. Regenerate with `tsumikai baseline` after fixing items.\n")
        yaml.safe_dump({"generated": str(today), "debt": debt}, f, sort_keys=False)
    print(f"wrote {path}: {len(debt)} item(s)" + ("" if a.junit else
          " (no --junit given: controls that need a passing test were recorded as open)"))
    print("Review every entry, then merge the file to the target branch in its own change: the gate reads the "
          "baseline from the base revision.")
    return 0


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse exits 2 by default, which would read as amber
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _scope_args(c) -> None:
    c.add_argument("--repo", default=".")
    c.add_argument("--base", help="git ref to compare against (the merge base is used). Default: detected "
                   "from the CI environment, or TSUMIKAI_BASE")
    c.add_argument("--base-dir", help="directory snapshot to compare against (no git needed)")
    c.add_argument("--full", action="store_true", help="review the whole repository; everything not in baseline.yaml counts as new")
    c.add_argument("--head", help="git ref to evaluate (default: the working tree)")
    c.add_argument("--revision", help="revision label to bind the decision to (default: git HEAD)")
    c.add_argument("--environment", help="target environment for a deployment gate (binds exceptions)")
    c.add_argument("--junit", action="append", help="JUnit XML from this revision's test run (repeatable)")
    c.add_argument("--tf-plan", help="`terraform show -json` output: the effective configuration")
    c.add_argument("--base-tf-plan", help="the same for the base revision, when comparing plan to plan")
    c.add_argument("--findings", action="append", help="SARIF from an external scanner (repeatable)")
    c.add_argument("--evidence-manifest", action="append", help="evidence manifest written by `tsumikai "
                   "evidence manifest` in the job that produced the JUnit or SARIF files (repeatable)")
    c.add_argument("--provenance-provider", choices=["auto", "github-actions", "none"], default="auto",
                   help="CI provider asked to confirm where evidence came from (default: detected)")
    c.add_argument("--hypotheses", help="JSON list of proposed (e.g. AI-generated) threat scenarios. List it "
                   "in an evidence manifest to record which job produced it")
    c.add_argument("--reviewed-by", help="identity of a designated reviewer who approved this change, as "
                   "attested by the pipeline; clears coverage gaps, removed guard registrations, hypotheses "
                   "and architecture review items")
    c.add_argument("--inputs-approved-by", help="identity of the code owner whose approval of this revision's "
                   ".tsumikai/ edits the pipeline has verified; only used with policy inputs_from: head-if-codeowners")
    c.add_argument("--today", help=argparse.SUPPRESS)


def main(argv=None) -> int:
    ap = _Parser(prog="tsumikai", description="Continuous threat-model gate for CI/CD.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="threat-model a change and decide green / amber / red",
                       epilog="exit codes: 0 green, 1 red, 2 amber, 3 no verdict (run error)")
    _scope_args(c)
    c.add_argument("--report", help="write the markdown report here")
    c.add_argument("--json", help="write the machine-readable decision here")
    c.add_argument("--format", choices=["console", "markdown", "json"], default="console")
    c.add_argument("--advisory", action="store_true", help="do not enforce: exit 0 for any completed decision "
                   "(the report still says amber or red; a run error still exits 3)")
    c.set_defaults(fn=cmd_check)

    v = sub.add_parser("validate", help="check the .tsumikai/ files: keys, values, references, dates")
    v.add_argument("--repo", default=".")
    v.add_argument("--today", help=argparse.SUPPRESS)
    v.set_defaults(fn=cmd_validate)

    x = sub.add_parser("explain", help="explain one threat: why it was raised and what clears it")
    x.add_argument("id", help="threat ID, e.g. TSM-1a2b3c4d5e6f (a unique prefix is enough)")
    _scope_args(x)
    x.set_defaults(fn=cmd_explain)

    g = sub.add_parser("coverage", help="show what was analysed, control evidence per element, and gaps")
    _scope_args(g)
    g.set_defaults(fn=cmd_coverage)

    m = sub.add_parser("impact", help="show what a change affects: routes edited, routes reached through "
                       "changed code, invariants, and the state of each control's evidence")
    _scope_args(m)
    m.add_argument("--format", choices=["console", "json"], default="console")
    m.set_defaults(fn=cmd_impact)

    ar = sub.add_parser("architecture", help="show the cross-component architecture: components, flows "
                        "and trust boundaries a change touches")
    _scope_args(ar)
    ar.add_argument("--format", choices=["console", "json"], default="console")
    ar.set_defaults(fn=cmd_architecture)

    d = sub.add_parser("doctor", help="check that a repository is ready and show what tsumikai cannot analyse in it")
    d.add_argument("--repo", default=".")
    d.set_defaults(fn=cmd_doctor)

    k = sub.add_parser("controls", help="list the control catalogue, or show one control")
    k.add_argument("id", nargs="?", help="control ID, e.g. CTL-TENANT-ISOLATION")
    k.add_argument("--repo", default=".", help="repository whose model may define its own controls")
    k.set_defaults(fn=cmd_controls)

    h = sub.add_parser("hypothesize", help="optional: an agent reads the repository and proposes threat "
                       "scenarios the rules may have missed (sends the source it reads to the model provider you choose)")
    for flag in ("--repo", "--base", "--base-dir", "--head", "--revision", "--today"):
        h.add_argument(flag, default="." if flag == "--repo" else None)
    h.add_argument("--full", action="store_true")
    h.add_argument("--out", default="tsumikai-hypotheses.json")
    h.add_argument("--provider", choices=["anthropic", "openai", "gemini", "openai-compatible"],
                   help="whose model runs the agent (default: anthropic, or TSUMIKAI_AI_PROVIDER). "
                        "openai-compatible is any service or local server with an OpenAI-style API; give --base-url")
    h.add_argument("--model", help="model to use (default for anthropic: claude-opus-5-5; needed for the "
                                   "other providers; or TSUMIKAI_AI_MODEL)")
    h.add_argument("--base-url", metavar="URL", help="API address for an OpenAI-compatible provider, for example "
                                                     "http://localhost:11434/v1 (or TSUMIKAI_AI_BASE_URL)")
    h.add_argument("--api-key-env", metavar="NAME", help="environment variable that holds the API key "
                                                         "(default: ANTHROPIC_API_KEY, OPENAI_API_KEY or GEMINI_API_KEY)")
    h.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"],
                   help="how hard the model works on each step (anthropic only; default: high)")
    h.add_argument("--max-steps", type=int, default=40, metavar="N",
                   help="stop after N model turns (default: 40); scenarios recorded so far are kept")
    h.add_argument("--exclude", action="append", metavar="GLOB",
                   help="never show the agent files matching this glob (repeatable). Files that commonly "
                        "hold credentials, such as .env and *.pem, are always withheld")
    h.add_argument("--trace", metavar="FILE",
                   help="write what the agent did (tool calls, files read, token use; no file contents)")
    h.add_argument("--verbose", action="store_true", help="print each tool call as it happens")
    h.set_defaults(fn=cmd_hypothesize)

    pr = sub.add_parser("promote", help="write a threat scenario a reviewer accepted into the model, so it is "
                        "raised on every run and cleared by a test bound to it")
    pr.add_argument("hypotheses", help="hypotheses file holding the scenario")
    pr.add_argument("--pick", type=int, metavar="N", help="which scenario to accept (omit to list them)")
    pr.add_argument("--control", metavar="CTL-ID", help="the control that answers the threat")
    pr.add_argument("--accepted-by", metavar="WHO", help="the person or team who agreed the threat is real")
    pr.add_argument("--id", metavar="ID", help="id for the threat (default: the next free THR-NNN)")
    pr.add_argument("--severity", choices=["low", "medium", "high", "critical"],
                    help="override the severity the scenario was proposed with")
    pr.add_argument("--repo", default=".")
    pr.add_argument("--today", default=None)
    pr.add_argument("--dry-run", action="store_true", help="show the entry without writing it")
    pr.set_defaults(fn=cmd_promote)

    i = sub.add_parser("init", help="scaffold .tsumikai/ (model, policy, exceptions)")
    i.add_argument("--repo", default=".")
    i.set_defaults(fn=cmd_init)

    s = sub.add_parser("story", help="print security acceptance criteria for story refinement")
    s.add_argument("--control", action="append", help="limit to these control IDs")
    s.set_defaults(fn=cmd_story)

    b = sub.add_parser("baseline", help="record existing open threats as owned, dated debt")
    b.add_argument("--repo", default=".")
    b.add_argument("--junit", action="append", help="JUnit XML from this revision's test run. Without it, "
                   "controls that need a passing test are recorded as debt even where the test exists")
    b.add_argument("--today", help=argparse.SUPPRESS)
    b.set_defaults(fn=cmd_baseline)

    ev = sub.add_parser("evidence", help="write or check an evidence manifest: where test and scanner "
                        "results came from").add_subparsers(dest="evidence_cmd", required=True)
    em = ev.add_parser("manifest", help="write the manifest in the job that produced the evidence")
    em.add_argument("--junit", action="append", help="JUnit XML this job produced (repeatable)")
    em.add_argument("--findings", action="append", help="SARIF this job produced (repeatable)")
    em.add_argument("--hypotheses", action="append", help="hypotheses file (proposed threat scenarios) this "
                    "job produced (repeatable)")
    em.add_argument("--out", default=provenance.DEFAULT_MANIFEST)
    em.add_argument("--job", help="the job's name as the CI provider shows it, for example `test (3.12)` "
                    "(default: the CI job key)")
    em.add_argument("--artifact", help="name of the CI artifact the evidence and this manifest are uploaded in")
    em.add_argument("--status", choices=provenance.COMPLETION, default="complete", help="whether evidence "
                    "production finished. A complete run may contain failing tests")
    em.add_argument("--environment", help="environment the evidence applies to")
    em.add_argument("--producer", help="tool that wrote the evidence, for example pytest")
    em.add_argument("--producer-version")
    for flag in ("--repository", "--revision", "--workflow", "--run-id"):
        em.add_argument(flag, help="override the value read from the CI environment")
    em.add_argument("--run-attempt", type=int, help="override the value read from the CI environment")
    em.set_defaults(fn=cmd_evidence_manifest)
    evv = ev.add_parser("verify", help="check evidence files against their manifests without running the gate",
                        epilog="exit codes: 0 every file verified, 1 otherwise, 3 the CI provider could not be asked")
    evv.add_argument("--repo", default=".", help="repository whose .tsumikai/policy.yaml names the approved producers")
    evv.add_argument("--manifest", action="append", required=True)
    evv.add_argument("--junit", action="append")
    evv.add_argument("--findings", action="append")
    evv.add_argument("--hypotheses", action="append", help="checked against evidence.hypotheses.producers")
    evv.add_argument("--repository", help="expected repository (owner/name); overrides policy")
    evv.add_argument("--revision", help="expected revision (default: git HEAD)")
    evv.add_argument("--workflow", help="approved workflow path; overrides policy")
    evv.add_argument("--job", action="append", help="required job name for --workflow (repeatable)")
    evv.add_argument("--environment")
    evv.add_argument("--max-age-hours", type=float)
    evv.add_argument("--provenance-provider", choices=["auto", "github-actions", "none"], default="auto")
    evv.add_argument("--format", choices=["console", "json"], default="console")
    evv.set_defaults(fn=cmd_evidence_verify)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
