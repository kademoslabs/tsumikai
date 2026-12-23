"""Evidence provenance: where an evidence file came from, and whether it applies to this assessment.

Three things are compared, and only two of them are trusted:

  expected   what policy approves (`evidence.provenance`). Policy is read from the base revision, so the
             change under review cannot edit it.
  observed   what the CI provider reports about the run that produced the evidence. The change does not
             write it. A provider is anything with `observe(manifest) -> Observed | None`.
  claimed    the manifest that travels with the evidence. It is NOT trusted: it tells the verifier what
             to look up, and it gives useful diagnostics when no provider is available.

A manifest (schema_version 1) is a JSON object:

  schema_version     1
  provider           github-actions | circleci | local | ...
  repository_id      owner/name
  revision           the commit the evidence was produced from
  workflow_id        path of the workflow definition, e.g. .github/workflows/ci.yml
  workflow_revision  commit the workflow definition was loaded from (informational)
  job_id             the producing job, as the CI provider names it
  run_id             the workflow execution
  run_attempt        integer, 1 for the first attempt
  producer           the tool that wrote the evidence, e.g. pytest (informational)
  producer_version   informational
  generated_at       RFC 3339 timestamp
  subjects           [{path, kind: junit | sarif | hypotheses, sha256}]
  artifact           name of the CI artifact that carries the subjects (optional; needed for a provider
                     to observe their digests)
  environment        the environment the evidence applies to (optional)
  completion_status  complete | partial | failed | cancelled: whether evidence PRODUCTION finished.
                     A complete run may still contain failing tests.

`assess` gives each evidence file one state. The first failing check decides it:

  1 unsupported          the manifest is not a version this release reads
  2 integrity_failure    the file is not the file the manifest (or the producing run) recorded
  3 repository_mismatch  produced in another repository
  4 revision_mismatch    produced from another commit
  5 producer_mismatch    not an approved workflow and job, the workflow definition is changed by this
                         change, the run does not exist, or the evidence is for another environment
  6 incomplete           production did not finish, or a required job produced no complete evidence
  7 expired              older than policy allows, or the job ran again in a later attempt
  8 unverified           everything claimed is consistent, but no provider confirmed it
    verified             a provider confirmed every check
  ambiguous              more than one manifest claims the file or the same producing job

Only `verified` evidence gets credit when policy says `mode: require`. Provenance says where a result
came from. It does not say the test or the scanner finding is right.

A hypotheses file (proposed threat scenarios) is a subject like any other, with two differences. Its
approved producers are listed separately (`evidence.hypotheses.producers`), because the job that runs the
change's own tests is not an independent source of scenarios. And its scenarios are used whatever its
state: a scenario can only ask for review, so dropping one would be the unsafe direction. What the state
decides is whether the file counts as the independent scenario pass that policy may require.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

SCHEMA_VERSION = 1
STATES = ("verified", "unverified", "revision_mismatch", "repository_mismatch", "producer_mismatch",
          "integrity_failure", "incomplete", "expired", "unsupported", "ambiguous")
MODES = ("off", "report", "require")
COMPLETION = ("complete", "partial", "failed", "cancelled")
KINDS = ("junit", "sarif", "hypotheses")
REQUIRED = ("repository_id", "revision", "workflow_id", "job_id", "run_id", "run_attempt", "generated_at",
            "subjects", "completion_status")
DEFAULT_MANIFEST = "tsumikai-evidence.json"
MAX_ARTIFACT_BYTES = 50_000_000
MAX_MEMBER_BYTES = 200_000_000
SHA256 = re.compile(r"^[0-9a-f]{64}$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class ProviderError(Exception):
    """The provider could not be asked. This is an operational failure, not a statement about the evidence."""


def clean(v, limit: int = 100) -> str:
    """A manifest is untrusted input that ends up in a report. Keep plain characters only."""
    s = re.sub(r"[^A-Za-z0-9_.@:/()\[\], +=-]", "?", str(v if v is not None else ""))
    return s[:limit] + ("…" if len(s) > limit else "")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_time(v) -> dt.datetime | None:
    if not isinstance(v, str):
        return None
    try:
        t = dt.datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def same_revision(a: str, b: str) -> bool:
    a, b = (a or "").split("+")[0].lower(), (b or "").split("+")[0].lower()
    return len(a) >= 7 and len(b) >= 7 and (a.startswith(b) or b.startswith(a))


# ---- what policy expects ---------------------------------------------------------------------------

@dataclass
class Expected:
    mode: str = "report"
    repository: str | None = None
    producers: list = field(default_factory=list)    # [{"workflow": path, "jobs": [name or glob]}]
    max_age_hours: float | None = 24
    revision: str = ""
    environment: str | None = None
    changed: set | None = None    # files this change edits; None when there is no base to compare with
    producers_setting: str = "evidence.provenance.producers"

    @classmethod
    def from_policy(cls, policy: dict, revision: str = "", environment: str | None = None,
                    changed: set | None = None, repository: str | None = None) -> "Expected":
        p = (policy.get("evidence") or {}).get("provenance") or {}
        producers = [{"workflow": str(x.get("workflow") or ""), "jobs": [str(j) for j in x.get("jobs") or []]}
                     for x in p.get("producers") or [] if isinstance(x, dict)]
        mode = "off" if p.get("mode") is False else p.get("mode") or "report"    # YAML reads `off` as false
        return cls(mode, p.get("repository") or repository, producers,
                   p.get("max_age_hours"), revision, environment, changed)

    @classmethod
    def for_hypotheses(cls, policy: dict, revision: str = "", environment: str | None = None,
                       changed: set | None = None, repository: str | None = None) -> "Expected":
        """The same checks, against the producers approved to propose threat scenarios."""
        exp = cls.from_policy(policy, revision, environment, changed, repository)
        h = (policy.get("evidence") or {}).get("hypotheses") or {}
        exp.producers = [{"workflow": str(x.get("workflow") or ""), "jobs": [str(j) for j in x.get("jobs") or []]}
                         for x in h.get("producers") or [] if isinstance(x, dict)]
        exp.producers_setting = "evidence.hypotheses.producers"
        return exp

    def producer_for(self, workflow: str, job: str) -> dict | None:
        for p in self.producers:
            if p["workflow"] == workflow and (not p["jobs"] or any(fnmatchcase(job, g) for g in p["jobs"])):
                return p
        return None


# ---- what a provider observed ----------------------------------------------------------------------

@dataclass
class Observed:
    provider: str
    found: bool = True                 # False: the provider has no such run
    repository: str = ""
    revisions: set = field(default_factory=set)
    workflow: str = ""
    jobs: dict = field(default_factory=dict)   # name -> {"status", "conclusion", "attempt", "completed_at"}
    digests: set | None = None         # sha256 of every file the run uploaded in the named artifact
    digest_note: str = ""              # why digests is None


class GitHubActions:
    """Reads a workflow run, its jobs and its artifacts from the GitHub REST API with a read-only token
    (`actions: read`). Nothing is taken from the manifest except which run and artifact to look up."""
    name = "github-actions"

    def __init__(self, token: str, repository: str, api_url: str = "https://api.github.com",
                 own_run_id: str = "", own_sha: str = ""):
        if not REPO.match(repository or ""):
            raise ProviderError(f"`{clean(repository)}` is not a repository name (owner/name)")
        u = urllib.parse.urlparse(api_url)
        if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost"):
            raise ProviderError("the GitHub API URL must use https")
        self.token, self.repository, self.api = token, repository, api_url.rstrip("/")
        self.own_run_id, self.own_sha = str(own_run_id or ""), own_sha or ""
        self._cache: dict = {}

    @classmethod
    def from_env(cls, env, repository: str | None = None) -> "GitHubActions | None":
        token = env.get("TSUMIKAI_GITHUB_TOKEN") or env.get("GITHUB_TOKEN")
        repo = repository or env.get("GITHUB_REPOSITORY")
        if env.get("GITHUB_ACTIONS") != "true" or not token or not repo:
            return None
        return cls(token, repo, env.get("GITHUB_API_URL") or "https://api.github.com",
                   env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_SHA", ""))

    # -- HTTP
    def _open(self, url: str, accept: str = "application/vnd.github+json"):
        api_host = urllib.parse.urlparse(self.api).netloc

        class _Redirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                new = super().redirect_request(req, fp, code, msg, headers, newurl)
                # the artifact download redirects to blob storage: the token must not follow it
                if new is not None and urllib.parse.urlparse(newurl).netloc != api_host:
                    new.headers.pop("Authorization", None)
                    new.unredirected_hdrs.pop("Authorization", None)
                return new

        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {self.token}", "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "tsumikai"})
        return urllib.request.build_opener(_Redirect).open(req, timeout=30)

    def _get(self, path: str):
        try:
            with self._open(self.api + path) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            hint = (" The job needs `permissions: actions: read` and a token." if e.code in (401, 403) else "")
            raise ProviderError(f"GitHub answered {e.code} for {path.split('?')[0]}.{hint}") from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise ProviderError(f"GitHub could not be reached for {path.split('?')[0]} ({e})") from e

    def _pages(self, path: str, key: str) -> list:
        out, page = [], 1
        while page <= 20:
            data = self._get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
            items = (data or {}).get(key) or []
            out += items
            if len(items) < 100:
                break
            page += 1
        return out

    def _artifact_digests(self, run: str, name: str) -> tuple:
        arts = [a for a in self._pages(f"/repos/{self.repository}/actions/runs/{run}/artifacts", "artifacts")
                if a.get("name") == name and not a.get("expired")]
        if not arts:
            return None, f"the run has no artifact named `{clean(name)}`"
        digests: set = set()
        for a in arts[:5]:
            if (a.get("size_in_bytes") or 0) > MAX_ARTIFACT_BYTES:
                return None, f"artifact `{clean(name)}` is larger than {MAX_ARTIFACT_BYTES // 1_000_000} MB"
            try:
                with self._open(f"{self.api}/repos/{self.repository}/actions/artifacts/{int(a['id'])}/zip") as r:
                    blob = r.read(MAX_ARTIFACT_BYTES + 1)
            except urllib.error.HTTPError as e:
                raise ProviderError(f"GitHub answered {e.code} when downloading artifact `{clean(name)}`. "
                                    "The job needs `permissions: actions: read`.") from e
            except (urllib.error.URLError, OSError) as e:
                raise ProviderError(f"artifact `{clean(name)}` could not be downloaded ({e})") from e
            want = str(a.get("digest") or "")
            if want.startswith("sha256:") and hashlib.sha256(blob).hexdigest() != want[7:]:
                raise ProviderError(f"artifact `{clean(name)}` does not match the digest GitHub recorded for it")
            try:
                total = 0
                with zipfile.ZipFile(io.BytesIO(blob)) as z:
                    for info in z.infolist():
                        total += info.file_size
                        if total > MAX_MEMBER_BYTES:
                            return None, f"artifact `{clean(name)}` unpacks to more than tsumikai will read"
                        if not info.is_dir():
                            digests.add(hashlib.sha256(z.read(info)).hexdigest())
            except zipfile.BadZipFile as e:
                raise ProviderError(f"artifact `{clean(name)}` is not a zip archive ({e})") from e
        return digests, ""

    def observe(self, manifest: dict) -> Observed | None:
        run = str(manifest.get("run_id") or "")
        if not run.isdigit():
            return Observed(self.name, found=False)
        key = (run, str(manifest.get("artifact") or ""))
        if key in self._cache:
            return self._cache[key]
        data = self._get(f"/repos/{self.repository}/actions/runs/{run}")
        if data is None:
            o = Observed(self.name, found=False)
        else:
            o = Observed(self.name, repository=str((data.get("repository") or {}).get("full_name") or ""),
                         revisions={str(data.get("head_sha") or "")},
                         workflow=str(data.get("path") or "").split("@")[0])
            if run == self.own_run_id and self.own_sha:
                # the gate runs in the same execution, so it was started for the same commit
                o.revisions.add(self.own_sha)
            for j in self._pages(f"/repos/{self.repository}/actions/runs/{run}/jobs?filter=latest", "jobs"):
                o.jobs[str(j.get("name"))] = {"status": j.get("status"), "conclusion": j.get("conclusion"),
                                              "attempt": j.get("run_attempt"), "completed_at": j.get("completed_at")}
            if manifest.get("artifact"):
                o.digests, o.digest_note = self._artifact_digests(run, str(manifest["artifact"]))
            else:
                o.digest_note = "the manifest names no artifact, so the uploaded files could not be compared"
        self._cache[key] = o
        return o


def provider_from_env(env, choice: str = "auto", repository: str | None = None):
    """The provider for this environment, or None. `choice` is auto | github-actions | none."""
    if choice == "none":
        return None
    p = GitHubActions.from_env(env, repository)
    if p is None and choice == "github-actions":
        raise ProviderError("the GitHub Actions provider needs GITHUB_ACTIONS=true, GITHUB_REPOSITORY and a "
                            "token in GITHUB_TOKEN (with `permissions: actions: read`)")
    return p


# ---- manifests -------------------------------------------------------------------------------------

def load_manifest(path: str) -> dict:
    """Returns {"path", "data", "problem"}. A manifest that cannot be used keeps its problem; a missing
    file raises OSError, because an input the pipeline promised cannot be treated as absent."""
    with open(path, "rb") as f:
        raw = f.read()
    m = {"path": path, "data": {}, "problem": ""}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        m["problem"] = f"is not JSON ({clean(e, 60)})"
        return m
    if not isinstance(data, dict):
        m["problem"] = "is not a JSON object"
        return m
    m["data"] = data
    v = data.get("schema_version")
    if v != SCHEMA_VERSION or isinstance(v, bool):
        m["problem"] = (f"has schema_version {clean(v, 20)}; this release reads version {SCHEMA_VERSION}"
                        if v is not None else "has no schema_version")
        return m
    missing = [k for k in REQUIRED if data.get(k) in (None, "") and k != "subjects"]
    if "subjects" not in data:
        missing.append("subjects")
    if missing:
        m["problem"] = f"is missing {', '.join(missing)}"
    elif not isinstance(data["subjects"], list) or not all(
            isinstance(s, dict) and SHA256.match(str(s.get("sha256") or "")) and s.get("path")
            for s in data["subjects"]):
        m["problem"] = "has a subject without a path and a sha256 digest"
    elif isinstance(data["run_attempt"], bool) or not isinstance(data["run_attempt"], int) or data["run_attempt"] < 1:
        m["problem"] = "has a run_attempt that is not a positive integer"
    elif parse_time(data["generated_at"]) is None:
        m["problem"] = "has a generated_at that is not a timestamp"
    elif data["completion_status"] not in COMPLETION:
        m["problem"] = f"has completion_status `{clean(data['completion_status'], 20)}`"
    return m


def split_manifests(paths: list) -> tuple:
    """(manifests for test and scanner evidence, manifests for hypotheses files). The two are checked
    against different approved producers. A manifest that lists both kinds is checked against both; one
    that cannot be read is reported with the evidence."""
    evidence, hypotheses = [], []
    for p in paths or []:
        kinds = {str(s.get("kind")) for s in _subjects(load_manifest(p))}
        if "hypotheses" in kinds:
            hypotheses.append(p)
        if kinds != {"hypotheses"}:
            evidence.append(p)
    return evidence, hypotheses


def _subjects(m: dict) -> list:
    s = m["data"].get("subjects")
    return [x for x in s if isinstance(x, dict)] if isinstance(s, list) else []


def _identity(m: dict) -> tuple:
    d = m["data"]
    return tuple(str(d.get(k)) for k in ("repository_id", "workflow_id", "job_id", "run_id", "run_attempt"))


def _manifest_state(m: dict, exp: Expected, obs: Observed | None, now: dt.datetime) -> tuple:
    """Checks 3 to 8 for one manifest: (state, reason, passed the identity checks 3 to 5)."""
    d = m["data"]
    repo, wf, job = str(d["repository_id"]), str(d["workflow_id"]), str(d["job_id"])
    if obs is not None and not obs.found:
        return "producer_mismatch", (f"run {clean(d['run_id'], 30)} does not exist in "
                                     f"{clean(exp.repository or repo)}"), False
    # 3 repository
    if exp.repository and repo.lower() != exp.repository.lower():
        return "repository_mismatch", f"produced in {clean(repo)}, not {clean(exp.repository)}", False
    if obs is not None and obs.repository.lower() != repo.lower():
        return "repository_mismatch", (f"the run belongs to {clean(obs.repository)}, not "
                                       f"{clean(repo)} as the manifest says"), False
    # 4 revision
    if exp.revision and not same_revision(str(d["revision"]), exp.revision):
        return "revision_mismatch", (f"produced from revision {clean(d['revision'], 12)}, not "
                                     f"{clean(exp.revision, 12)}"), False
    if obs is not None and exp.revision and not any(same_revision(r, exp.revision) for r in obs.revisions):
        return "revision_mismatch", (f"the run was for revision {clean(sorted(obs.revisions)[0], 12)}, not "
                                     f"{clean(exp.revision, 12)}"), False
    # 5 producer
    if exp.producers and exp.producer_for(wf, job) is None:
        return "producer_mismatch", f"`{clean(job)}` in {clean(wf)} is not an approved producer", False
    if obs is not None and obs.workflow != wf:
        return "producer_mismatch", (f"the run used {clean(obs.workflow)}, not {clean(wf)} as the manifest "
                                     "says"), False
    if obs is not None and job not in obs.jobs:
        names = ", ".join(clean(n, 40) for n in sorted(obs.jobs)[:6])
        return "producer_mismatch", f"the run has no job named `{clean(job)}` (it has: {names})", False
    if exp.changed is not None and wf in exp.changed:
        return "producer_mismatch", (f"this change edits {clean(wf)}, so the workflow that produced the "
                                     "evidence is not the approved one"), False
    if d.get("environment") and exp.environment and str(d["environment"]) != exp.environment:
        return "producer_mismatch", (f"produced for environment {clean(d['environment'], 40)}, not "
                                     f"{clean(exp.environment, 40)}"), False
    # 6 completeness of this record
    if d["completion_status"] != "complete":
        return "incomplete", f"evidence production was {d['completion_status']}", True
    seen = obs.jobs[job] if obs is not None else None
    if seen is not None and (seen.get("status") != "completed" or seen.get("conclusion") not in ("success", "failure")):
        return "incomplete", (f"job `{clean(job)}` is {clean(seen.get('conclusion') or seen.get('status'), 20)}"), True
    # 7 age and superseded attempts
    if seen is not None and isinstance(seen.get("attempt"), int) and seen["attempt"] != d["run_attempt"]:
        if seen["attempt"] > d["run_attempt"]:
            return "expired", (f"job `{clean(job)}` ran again in attempt {seen['attempt']}; this evidence is "
                               f"from attempt {d['run_attempt']}"), True
        return "producer_mismatch", f"job `{clean(job)}` has not run in attempt {d['run_attempt']}", False
    when = parse_time((seen or {}).get("completed_at")) or parse_time(d["generated_at"])
    if exp.max_age_hours and when is not None:
        age = (now - when).total_seconds() / 3600
        if age > exp.max_age_hours:
            return "expired", f"produced {age:.0f} hours ago; policy allows {exp.max_age_hours:g}", True
    # 8 was any of this observed?
    if not exp.producers:
        return "unverified", f"policy names no approved producers ({exp.producers_setting})", True
    if obs is None:
        return "unverified", "the manifest is self-declared: no CI provider confirmed it", True
    return "verified", f"confirmed by {obs.provider}", True


def assess(evidence: list, manifest_paths: list, exp: Expected, provider=None,
           now: dt.datetime | None = None) -> dict:
    """evidence: [(path, kind)]. Returns the provenance section of the report:
    {"mode", "provider", "evidence": [record per file], "manifests": [{"path", "state", "reason"}]}.
    Raises OSError for a manifest that cannot be opened and ProviderError when the provider fails."""
    now = now or dt.datetime.now(dt.timezone.utc)
    manifests, seen = [], set()
    for p in manifest_paths or []:
        m = load_manifest(p)
        canon = json.dumps(m["data"], sort_keys=True, default=str) if m["data"] else p
        if canon in seen:
            continue    # an identical copy is the same record, not a second one
        seen.add(canon)
        manifests.append(m)

    by_identity: dict = {}
    for m in manifests:
        if not m["problem"]:
            by_identity.setdefault(_identity(m), []).append(m)
    for group in by_identity.values():
        if len(group) > 1:
            for m in group:
                m["ambiguous"] = (f"{len(group)} different manifests claim job `{clean(m['data']['job_id'])}` "
                                  f"of run {clean(m['data']['run_id'], 30)}")

    for m in manifests:
        m["obs"] = None
        if m["problem"]:
            m["state"], m["reason"], m["identified"] = "unsupported", f"the manifest {m['problem']}", False
        elif m.get("ambiguous"):
            m["state"], m["reason"], m["identified"] = "ambiguous", m["ambiguous"], False
        else:
            m["obs"] = provider.observe(m["data"]) if provider is not None else None
            m["state"], m["reason"], m["identified"] = _manifest_state(m, exp, m["obs"], now)

    # a required job with no complete record makes the whole producer's evidence incomplete
    short: dict = {}
    for p in exp.producers:
        mine = [m for m in manifests if not m["problem"] and m["data"]["workflow_id"] == p["workflow"]]
        if not mine:
            continue
        done = [str(m["data"]["job_id"]) for m in mine
                if m["identified"] and m["state"] not in ("incomplete", "ambiguous")]
        missing = [g for g in p["jobs"] if not any(fnmatchcase(j, g) for j in done)]
        if missing:
            short[p["workflow"]] = ("required job(s) produced no complete evidence: "
                                    + ", ".join(clean(g, 40) for g in missing))
    for m in manifests:
        why = short.get(str(m["data"].get("workflow_id"))) if not m["problem"] else None
        if why and m["identified"] and m["state"] in ("verified", "unverified", "expired"):
            m["state"], m["reason"] = "incomplete", why

    records = []
    for path, kind in evidence:
        rec = {"file": path, "kind": kind, "state": "unverified", "reason": "", "manifest": None,
               "repository": None, "workflow": None, "job": None, "run_id": None, "run_attempt": None,
               "digest": None, "observed_by": None}
        records.append(rec)
        try:
            digest = sha256_file(path)
        except OSError:
            rec["reason"] = "the file could not be read"
            continue
        rec["digest"] = digest[:12]
        exact = [m for m in manifests if any(str(s.get("sha256")) == digest for s in _subjects(m))]
        named = [m for m in manifests if any(os.path.basename(str(s.get("path") or "")) == os.path.basename(path)
                                             for s in _subjects(m))]
        hits = exact or named
        if not hits:
            rec["reason"] = ("no evidence manifest was supplied (--evidence-manifest)" if not manifests
                             else "no supplied manifest lists this file")
            continue
        m = hits[0]
        d = m["data"]
        rec.update(manifest=m["path"], repository=clean(d.get("repository_id")), workflow=clean(d.get("workflow_id")),
                   job=clean(d.get("job_id")), run_id=clean(d.get("run_id"), 30), run_attempt=clean(d.get("run_attempt"), 10))
        if len(hits) > 1:
            rec.update(state="ambiguous", reason=f"{len(hits)} manifests list this file")
        elif m["state"] in ("unsupported", "ambiguous"):
            rec.update(state=m["state"], reason=m["reason"])
        elif not exact:
            rec.update(state="integrity_failure", reason="its content does not match the digest in the manifest")
        elif m["obs"] is not None and m["obs"].found and m["obs"].digests is not None and digest not in m["obs"].digests:
            rec.update(state="integrity_failure", reason=f"it is not a file the run uploaded in artifact "
                                                         f"`{clean(d.get('artifact'), 60)}`")
        elif m["state"] == "verified" and m["obs"].digests is None:
            rec.update(state="unverified", reason=m["obs"].digest_note)
        else:
            rec.update(state=m["state"], reason=m["reason"])
        if rec["state"] == "verified":
            rec["observed_by"] = m["obs"].provider
    return {"mode": exp.mode, "provider": getattr(provider, "name", None), "evidence": records,
            "manifests": [{"path": m["path"], "state": m["state"], "reason": m["reason"]} for m in manifests]}


def credited(section: dict, path: str) -> bool:
    """Whether policy lets this evidence file count. Under `require` only verified evidence does."""
    if section["mode"] != "require":
        return True
    return any(r["file"] == path and r["state"] == "verified" for r in section["evidence"])


# ---- writing a manifest in the producing job -------------------------------------------------------

def _ci_identity(env) -> dict:
    if env.get("GITHUB_ACTIONS") == "true":
        ref = env.get("GITHUB_WORKFLOW_REF", "")
        wf = ref.split("@")[0]
        repo = env.get("GITHUB_REPOSITORY", "")
        return {"provider": "github-actions", "repository_id": repo,
                "revision": env.get("GITHUB_SHA", ""),
                "workflow_id": wf[len(repo) + 1:] if repo and wf.startswith(repo + "/") else wf,
                "workflow_revision": env.get("GITHUB_WORKFLOW_SHA", ""), "job_id": env.get("GITHUB_JOB", ""),
                "run_id": env.get("GITHUB_RUN_ID", ""), "run_attempt": int(env.get("GITHUB_RUN_ATTEMPT") or 1)}
    if env.get("CIRCLECI"):
        return {"provider": "circleci",
                "repository_id": f"{env.get('CIRCLE_PROJECT_USERNAME', '')}/{env.get('CIRCLE_PROJECT_REPONAME', '')}",
                "revision": env.get("CIRCLE_SHA1", ""), "workflow_id": ".circleci/config.yml",
                "workflow_revision": env.get("CIRCLE_SHA1", ""), "job_id": env.get("CIRCLE_JOB", ""),
                "run_id": env.get("CIRCLE_WORKFLOW_ID", ""), "run_attempt": 1}
    return {"provider": "local", "repository_id": "local", "revision": "", "workflow_id": "local",
            "workflow_revision": "", "job_id": "local", "run_id": "local", "run_attempt": 1}


def build_manifest(files: list, env, now: dt.datetime | None = None, **over) -> tuple:
    """files: [(path, kind)]. Returns (manifest, warnings). A file that is missing is left out and the
    manifest says production failed, so a crashed test run cannot look complete."""
    now = now or dt.datetime.now(dt.timezone.utc)
    m = {"schema_version": SCHEMA_VERSION, **_ci_identity(env), "producer": "", "producer_version": "",
         "generated_at": now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "subjects": [], "completion_status": "complete"}
    m.update({k: v for k, v in over.items() if v not in (None, "")})
    warnings = []
    for path, kind in files:
        try:
            m["subjects"].append({"path": path.replace(os.sep, "/"), "kind": kind, "sha256": sha256_file(path)})
        except OSError as e:
            warnings.append(f"{path} could not be read ({e}); the manifest records production as failed")
            if m["completion_status"] == "complete":
                m["completion_status"] = "failed"
    return m, warnings
