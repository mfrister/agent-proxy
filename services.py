"""
Service presets: named descriptors granting a service controlled egress.

A service preset bundles everything one service needs into a single
`services:` entry in config.yaml:

  - hosts, each either fully allowed or restricted to a read-only rule set
    (package-registry rule data comes from registries.PRESETS), and
  - optionally a brokered credential: the agent's CLI is configured with a
    fake token and the proxy swaps in the real one before forwarding.

Presets are pure descriptors. Config.from_data (config.py) expands them into
the existing primitives — allowlist, restricted, credentials, host_config —
and the existing engines enforce: the rule engine in registries.py for
restricted hosts, CredentialBrokerAddon in addon.py for credentials.

See docs/service-presets.md for the threat model and per-preset details.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field

import registries
from gitlab_resolver import GitLabProjectResolver


@dataclass(frozen=True)
class ScopeParam:
    """One key an operator may set under an entry's `scope:` mapping."""

    name: str                  # key under an entry's `scope:` mapping
    pattern: str                # fullmatch-checked against each raw value
    list: bool = True           # True: YAML list; False: scalar
    required: bool = False


@dataclass(frozen=True)
class ScopeFlag:
    """One boolean opt-in key on a service entry, e.g. `write:`, `graphql:`."""

    name: str                  # boolean key on the entry, e.g. "write", "graphql"
    description: str            # shown by the management API and TUI
    unscoped: bool = False      # True: enabling this defeats scoping; warn loudly


@dataclass(frozen=True)
class CredentialSpec:
    """How a service's API token is presented on the wire."""

    header: str
    value_template: str         # contains "{token}", e.g. "token {token}"
    on_host: str | None = None  # literal host the credential attaches to;
                                # None = the entry's `host` (self-hosted services)
    fake_prefix: str = ""       # prefix for auto-generated fake tokens, so the
    fake_length: int = 32       # fake passes the client's local format checks

    def wrap(self, token: str) -> str:
        return self.value_template.replace("{token}", token)


@dataclass(frozen=True)
class ServicePreset:
    name: str = ""               # the SERVICE_PRESETS key; used in error messages
    hosts: dict = field(default_factory=dict)
    # host -> registries.HostRules (restricted) | None (fully allowed)
    credential: CredentialSpec | None = None
    host_param: ScopeParam | None = None
    # entry must supply `host:`, validated against host_param.pattern; when
    # credential.on_host is None the host also carries the credential
    # (self-hosted services). Replaces the old bare `param_host: bool`.
    scope_params: tuple = ()     # tuple[ScopeParam, ...] — keys under `scope:`
    scope_flags: tuple = ()      # tuple[ScopeFlag, ...] — boolean opt-in keys
    scope_template: Callable | None = None
    # (escaped: dict[str, str], flags: dict[str, bool], host: str | None)
    #     -> dict[host, rule-spec dict]

    def build_scope(self, raw: dict) -> dict:
        """Validate raw `scope:` values and return {param: escaped-alternation}.

        Every raw value is checked against its ScopeParam's pattern with
        re.fullmatch, then escaped through registries.literal_alternation --
        the single place operator input turns into regex. scope_template
        only ever sees this escaped output, never a raw operator string, so
        a preset author cannot forget to escape it.
        """
        raw = raw or {}
        known = {p.name: p for p in self.scope_params}
        unknown = sorted(k for k in raw if k not in known)
        if unknown:
            raise ValueError(
                f"{self.name}: unknown scope param(s): {', '.join(unknown)}; "
                f"available: {sorted(known)}"
            )

        escaped = {}
        for param in self.scope_params:
            if param.name not in raw:
                if param.required:
                    raise ValueError(
                        f"{self.name}: scope param {param.name!r} is required"
                    )
                continue
            value = raw[param.name]
            if param.list:
                if not isinstance(value, list) or not value:
                    raise ValueError(
                        f"{self.name}: scope param {param.name!r} must be a "
                        f"non-empty list, got {value!r}"
                    )
                items = value
            else:
                if isinstance(value, list):
                    raise ValueError(
                        f"{self.name}: scope param {param.name!r} must be a "
                        f"single value, not a list: {value!r}"
                    )
                items = [value]
            for item in items:
                if not isinstance(item, str):
                    raise ValueError(
                        f"{self.name}: scope param {param.name!r} value "
                        f"{item!r} must be a string"
                    )
                if not re.fullmatch(param.pattern, item):
                    raise ValueError(
                        f"{self.name}: scope param {param.name!r} value "
                        f"{item!r} does not match the required pattern"
                    )
            escaped[param.name] = registries.literal_alternation(items)

        if self.scope_params and not escaped:
            raise ValueError(
                f"{self.name}: at least one scope param must be supplied "
                f"({', '.join(p.name for p in self.scope_params)})"
            )
        return escaped


# ── GitHub / GitLab scoped rule builders ────────────────────────────────────────
#
# Curated, read-only-by-default rule sets for api.github.com and a self-hosted
# GitLab's /api/v4. `scope_template` callables below receive only the escaped
# alternation text `ServicePreset.build_scope` produces (never a raw operator
# string), plus the entry's boolean flags and (for gitlab) its host. Writes
# and GraphQL are opt-in flags; API access only, git-over-HTTPS is out of
# scope for this change (see docs/service-presets.md).

GH_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
GH_REPO = r"[A-Za-z0-9._-]{1,100}"
GH_NUM = r"\d{1,10}"                       # issue/PR number
GH_SHA = r"[0-9a-fA-F]{4,40}"              # commit/tree/blob sha, full or abbreviated
GH_REF = r"[A-Za-z0-9._/-]{1,250}"         # branch/tag/ref name; may contain '/'
GH_PATH = r"[A-Za-z0-9._/-]{0,512}"        # contents path; explicit class includes '/'
GH_STATE = r"open|closed|all"
GH_PER_PAGE = r"[1-9][0-9]{0,2}"           # 1-999
GH_PAGE = r"[1-9][0-9]{0,3}"               # 1-9999

GL_SEG = r"[A-Za-z0-9._-]{1,100}"          # one namespace/project path segment
# GitLab nests groups at most 20 levels deep, so a scoped group has at most
# 19 levels of subgroups below it.
GL_MAX_SUBGROUP_DEPTH = 19
GL_IID = r"\d{1,10}"                       # issue/MR internal id
GL_SHA = r"[0-9a-fA-F]{4,40}"
GL_REF = r"[A-Za-z0-9._/-]{1,250}"
GL_PATH = rf"(?:{GL_SEG}(?:(?:/|%2[fF]){GL_SEG}){{0,20}})?"
# repository file path: segments joined by a literal '/' or an explicitly
# spelled-out encoded separator ('%2f'/'%2F'), never a free '%' character
# class. A free '%' would let a segment carry an arbitrary percent-encoding
# (including an overlong/invalid UTF-8 encoding of '.' such as %C0%AE) past
# evaluate()'s literal-substring '%2e' traversal check -- the encoded
# separator has to be an explicit alternative, not a consequence of '%'
# being a free character, mirroring the npm preset's
# `/@{NPM_NAME}%2[fF]{NPM_NAME}` rule in registries.py.
GL_STATE = r"opened|closed|merged|all"
GL_PER_PAGE = r"[1-9][0-9]{0,2}"
GL_PAGE = r"[1-9][0-9]{0,3}"
GL_ID = r"\d{1,10}"                        # user/iteration/milestone id
GL_BOOL = r"true|false"
GL_SORT = r"asc|desc"
GL_TIMESTAMP = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})"
# free text (search term, milestone title) and label names: explicit ASCII
# classes, so an unusual character fails closed rather than widening the
# channel. A label list is comma-separated, so a label name excludes ','.
GL_TEXT = r"[A-Za-z0-9 _.,:;#@!?'()&+/-]{1,255}"
GL_LABEL = r"[A-Za-z0-9 _.:;#@!?'()&+/-]{1,255}"
GL_LABELS = rf"{GL_LABEL}(?:,{GL_LABEL}){{0,19}}"
# glab mr list filters: the same classes, shorter caps. Long enough for real
# search terms, label names and environment names, short enough to keep each
# value a small channel.
GL_FILTER_TEXT = r"[A-Za-z0-9 _.,:;#@!?'()&+/-]{1,100}"
GL_FILTER_LABEL = r"[A-Za-z0-9 _.:;#@!?'()&+/-]{1,64}"
GL_FILTER_LABELS = rf"{GL_FILTER_LABEL}(?:,{GL_FILTER_LABEL}){{0,9}}"
GL_MR_ORDER = (r"created_at|updated_at|merged_at|title|priority|label_priority|"
               r"milestone_due|popularity")
GL_BUILD_STATE = (r"created|waiting_for_resource|preparing|pending|running|success|"
                  r"failed|canceled|canceling|skipped|manual|scheduled")
GL_USERNAME = r"[A-Za-z0-9_.-]{1,64}"
GL_ISSUE_ORDER = (r"created_at|updated_at|priority|due_date|relative_position|"
                  r"label_priority|milestone_due|popularity|weight|title")
GL_ISSUE_IN = r"title|description|title,description|description,title"
GL_ISSUE_TYPE = r"issue|incident|test_case|task"
# glab iteration list (and its board/planning lookups): iteration metadata
# only -- title, description, dates, owning group id.
GL_ITERATION_QUERY = {"state": "opened|upcoming|current|closed|all",
                      "search": GL_FILTER_TEXT,
                      "include_ancestors": GL_BOOL, "include_descendants": GL_BOOL,
                      "updated_before": GL_TIMESTAMP, "updated_after": GL_TIMESTAMP,
                      "per_page": GL_PER_PAGE, "page": GL_PAGE}

_WRITE_BODY = dict(allow_body=True, max_body_bytes=65_536,
                    content_types=["application/json"])


def _github_rules(escaped: dict, flags: dict, host: str | None) -> dict:
    """Curated read-only (plus opt-in write/graphql) rules for api.github.com.

    {REPOS} is the union of the escaped exact `repos` and each escaped `orgs`
    entry followed by the bounded GH_REPO class -- an org alternative only
    matches when immediately followed by a literal '/', so `myorg` cannot
    prefix-match `myorg-evil`.
    """
    alts = []
    if "repos" in escaped:
        alts.append(escaped["repos"])
    if "orgs" in escaped:
        alts.append(f"{escaped['orgs']}/{GH_REPO}")
    repos = "(?:" + "|".join(alts) + ")"

    rules = [
        registries._r(f"/repos/{repos}"),
        registries._r(f"/repos/{repos}/contents"),
        registries._r(f"/repos/{repos}/contents/{GH_PATH}", query={"ref": GH_REF}),
        registries._r(f"/repos/{repos}/commits",
                      query={"sha": GH_REF, "per_page": GH_PER_PAGE, "page": GH_PAGE}),
        registries._r(f"/repos/{repos}/commits/{GH_SHA}"),
        registries._r(f"/repos/{repos}/branches",
                      query={"per_page": GH_PER_PAGE, "page": GH_PAGE}),
        registries._r(f"/repos/{repos}/branches/{GH_REF}"),
        registries._r(f"/repos/{repos}/pulls",
                      query={"state": GH_STATE, "per_page": GH_PER_PAGE, "page": GH_PAGE}),
        registries._r(f"/repos/{repos}/pulls/{GH_NUM}"),
        registries._r(f"/repos/{repos}/issues",
                      query={"state": GH_STATE, "per_page": GH_PER_PAGE, "page": GH_PAGE}),
        registries._r(f"/repos/{repos}/issues/{GH_NUM}"),
        registries._r(f"/repos/{repos}/git/refs"),
        registries._r(f"/repos/{repos}/git/refs/{GH_REF}"),
        registries._r(f"/repos/{repos}/git/trees/{GH_SHA}", query={"recursive": "0|1|true|false"}),
        registries._r(f"/repos/{repos}/git/blobs/{GH_SHA}"),
    ]

    request_headers = {"authorization"}
    if flags.get("write"):
        request_headers.add("content-type")
        rules += [
            registries._r(f"/repos/{repos}/issues", methods=["POST"], **_WRITE_BODY),
            registries._r(f"/repos/{repos}/issues/{GH_NUM}", methods=["PATCH"], **_WRITE_BODY),
            registries._r(f"/repos/{repos}/issues/{GH_NUM}/comments", methods=["POST"], **_WRITE_BODY),
            registries._r(f"/repos/{repos}/pulls", methods=["POST"], **_WRITE_BODY),
            registries._r(f"/repos/{repos}/pulls/{GH_NUM}", methods=["PATCH"], **_WRITE_BODY),
        ]
    if flags.get("graphql"):
        request_headers.add("content-type")
        rules.append(registries._r("/graphql", methods=["POST"], **_WRITE_BODY))

    return {"api.github.com": {"rules": rules, "request_headers": sorted(request_headers)}}


def _gitlab_encode(alternation: str) -> str:
    """Translate an already-escaped literal_alternation's '/' separators into
    GitLab's %2F project-id encoding. re.escape does not escape '/' (it is
    not a regex metacharacter), so the escaped text still has it literally;
    this is a wire-format transform on that already-safe text, not a second
    pass over raw operator input.
    """
    return alternation.replace("/", "%2[fF]")


def _gitlab_rules(escaped: dict, flags: dict, host: str | None) -> dict:
    """Curated read-only (plus opt-in write) rules for a self-hosted GitLab's
    /api/v4, scoped to {id} = the %2F-encoded project path. Every rule needs
    allow_percent=True since {id} always contains a literal '%'.
    """
    alts = []
    group_id = None
    if "projects" in escaped:
        alts.append(_gitlab_encode(escaped["projects"]))
    if "groups" in escaped:
        # A scoped group covers its subgroups at any depth GitLab allows.
        group_id = (f"{_gitlab_encode(escaped['groups'])}"
                    f"(?:%2[fF]{GL_SEG}){{0,{GL_MAX_SUBGROUP_DEPTH}}}")
        alts.append(f"{group_id}%2[fF]{GL_SEG}")
    project_id = "(?:" + "|".join(alts) + ")"
    base = f"/api/v4/projects/{project_id}"

    rules = [
        # The token's own user: glab calls this on `auth login`/`auth status`
        # and to resolve `--assignee=@me` (lookups by username go to the
        # denied /users). Fixed path, no query, GET/HEAD only, and
        # it returns the token owner rather than any project data.
        registries._r("/api/v4/user"),
        # glab issue create fetches the project with these flags first.
        registries._r(base, query={"license": GL_BOOL, "statistics": GL_BOOL,
                                   "with_custom_attributes": GL_BOOL},
                      allow_percent=True),
        registries._r(f"{base}/repository/files/{GL_PATH}",
                      query={"ref": GL_REF}, allow_percent=True),
        # Commit history; the filters narrow it by time, file, author name or
        # email (free text), and widen it at most to every in-project ref.
        registries._r(f"{base}/repository/commits",
                      query={"ref_name": GL_REF, "since": GL_TIMESTAMP,
                             "until": GL_TIMESTAMP, "path": GL_PATH,
                             "author": GL_FILTER_TEXT, "all": GL_BOOL,
                             "with_stats": GL_BOOL, "first_parent": GL_BOOL,
                             "trailers": GL_BOOL, "order": "default|topo",
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        registries._r(f"{base}/repository/commits/{GL_SHA}", allow_percent=True),
        # Commits and diff between two refs/SHAs of the project. from_project_id
        # (compare against another project's ref) stays out: it would read
        # that project's history and diffs.
        registries._r(f"{base}/repository/compare",
                      query={"from": GL_REF, "to": GL_REF, "straight": GL_BOOL,
                             "unidiff": GL_BOOL},
                      allow_percent=True),
        registries._r(f"{base}/repository/branches",
                      query={"per_page": GL_PER_PAGE, "page": GL_PAGE}, allow_percent=True),
        registries._r(f"{base}/repository/branches/{GL_REF}", allow_percent=True),
        # glab mr view/note/... without an IID resolve the checked-out (or
        # named) branch's MR via source_branch; the rest are glab mr list's
        # filter flags. --author/--assignee/--reviewer by username need the
        # denied /users lookup, so only @me (via /user) and @any get here.
        registries._r(f"{base}/merge_requests",
                      query={"state": GL_STATE, "per_page": GL_PER_PAGE, "page": GL_PAGE,
                             "source_branch": GL_REF, "target_branch": GL_REF,
                             "order_by": GL_MR_ORDER, "sort": GL_SORT,
                             "search": GL_FILTER_TEXT, "milestone": GL_FILTER_TEXT,
                             "environment": GL_FILTER_TEXT,
                             "labels": GL_FILTER_LABELS, "not[labels]": GL_FILTER_LABELS,
                             "wip": "yes|no", "scope": "assigned_to_me",
                             "author_id": GL_ID,
                             "assignee_id": rf"{GL_ID}|Any",
                             "reviewer_id": rf"{GL_ID}|Any",
                             "created_after": GL_TIMESTAMP,
                             "created_before": GL_TIMESTAMP,
                             "deployed_after": GL_TIMESTAMP,
                             "deployed_before": GL_TIMESTAMP},
                      allow_percent=True),
        # glab mr view sends these flags; other mr commands send none.
        registries._r(f"{base}/merge_requests/{GL_IID}",
                      query={"include_diverged_commits_count": GL_BOOL,
                             "render_html": GL_BOOL,
                             "include_rebase_in_progress": GL_BOOL},
                      allow_percent=True),
        # glab mr view fetches the approval state on every call and ignores a
        # failure, but client-go retries the proxy's 503 first, stalling it.
        registries._r(f"{base}/merge_requests/{GL_IID}/approval_state", allow_percent=True),
        registries._r(f"{base}/merge_requests/{GL_IID}/pipelines",
                      query={"per_page": GL_PER_PAGE, "page": GL_PAGE}, allow_percent=True),
        # The MR's change itself (glab mr diff, review): file paths, modes and
        # diff text of this project's MR only, no objects from elsewhere.
        registries._r(f"{base}/merge_requests/{GL_IID}/raw_diffs", allow_percent=True),
        registries._r(f"{base}/merge_requests/{GL_IID}/diffs",
                      query={"unidiff": GL_BOOL, "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        # The MR's commits (ids, messages, authors) and its diff versions
        # (glab mr diff without --raw, and the diff position of glab mr note
        # --file): the same change as the diffs above, nothing from elsewhere.
        registries._r(f"{base}/merge_requests/{GL_IID}/commits",
                      query={"per_page": GL_PER_PAGE, "page": GL_PAGE}, allow_percent=True),
        registries._r(f"{base}/merge_requests/{GL_IID}/versions",
                      query={"per_page": GL_PER_PAGE, "page": GL_PAGE}, allow_percent=True),
        registries._r(f"{base}/merge_requests/{GL_IID}/versions/{GL_ID}",
                      query={"unidiff": GL_BOOL}, allow_percent=True),
        # glab mr view --comments
        registries._r(f"{base}/merge_requests/{GL_IID}/discussions",
                      query={"sort": GL_SORT, "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        # glab issue list always sends in/order_by/sort; the rest are its
        # filter flags (--search, --label, --assignee, --created-after, ...).
        registries._r(f"{base}/issues",
                      query={"state": GL_STATE, "per_page": GL_PER_PAGE, "page": GL_PAGE,
                             "in": GL_ISSUE_IN, "order_by": GL_ISSUE_ORDER,
                             "sort": GL_SORT, "search": GL_TEXT,
                             "labels": GL_LABELS, "not[labels]": GL_LABELS,
                             "milestone": GL_TEXT, "confidential": GL_BOOL,
                             "issue_type": GL_ISSUE_TYPE, "iteration_id": GL_ID,
                             "assignee_id": rf"{GL_ID}|None|Any",
                             "not[assignee_id]": GL_ID,
                             "author_id": GL_ID, "not[author_id]": GL_ID,
                             "created_after": GL_TIMESTAMP,
                             "created_before": GL_TIMESTAMP,
                             "updated_after": GL_TIMESTAMP,
                             "updated_before": GL_TIMESTAMP},
                      allow_percent=True),
        registries._r(f"{base}/issues/{GL_IID}", allow_percent=True),
        # --milestone <title> on glab issue create/update resolves the title
        # to an id here (include_parent_milestones is the pre-16.7 spelling).
        registries._r(f"{base}/milestones",
                      query={"title": GL_TEXT, "state": "active|closed",
                             "include_parent_milestones": GL_BOOL,
                             "include_ancestors": GL_BOOL,
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        # glab iteration list. include_ancestors (glab always sends it) adds
        # the iterations of the project's parent groups, as with milestones.
        registries._r(f"{base}/iterations", query=GL_ITERATION_QUERY,
                      allow_percent=True),
        # glab label list (always with_counts=true) and the label picker of
        # glab issue create/update: names, colors, descriptions and counts.
        # GitLab's include_ancestor_groups defaults to true, so the parent
        # groups' labels come along, as with milestones and iterations.
        registries._r(f"{base}/labels",
                      query={"with_counts": GL_BOOL,
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        registries._r(f"{base}/issues/{GL_IID}/notes",
                      query={"sort": GL_SORT, "order_by": "created_at|updated_at",
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        # glab ci list/get/status/view/trace and job artifact: read-only
        # pipeline and job state. Pipeline variables (ci get --with-variables)
        # stay denied: they can carry trigger-time secrets.
        registries._r(f"{base}/pipelines",
                      query={"status": GL_BUILD_STATE,
                             "scope": "running|pending|finished|branches|tags",
                             "source": r"[a-z_]{1,40}", "ref": GL_REF, "sha": GL_SHA,
                             "yaml_errors": GL_BOOL, "name": GL_FILTER_TEXT,
                             "username": GL_USERNAME,
                             "updated_after": GL_TIMESTAMP, "updated_before": GL_TIMESTAMP,
                             "order_by": "id|status|ref|updated_at|user_id", "sort": GL_SORT,
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        registries._r(f"{base}/pipelines/latest", query={"ref": GL_REF}, allow_percent=True),
        registries._r(f"{base}/pipelines/{GL_ID}", allow_percent=True),
        registries._r(f"{base}/pipelines/{GL_ID}/jobs",
                      query={"scope[]": GL_BUILD_STATE, "include_retried": GL_BOOL,
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        registries._r(f"{base}/pipelines/{GL_ID}/bridges",
                      query={"per_page": GL_PER_PAGE, "page": GL_PAGE}, allow_percent=True),
        # glab schedule list. The list omits schedule variables; the
        # single-schedule GET returns them, so it stays denied.
        registries._r(f"{base}/pipeline_schedules",
                      query={"scope": "active|inactive",
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        # Pipelines a schedule triggered: plain pipeline objects, without
        # the schedule's variables.
        registries._r(f"{base}/pipeline_schedules/{GL_ID}/pipelines",
                      query={"scope": "running|pending|finished|branches|tags",
                             "status": GL_BUILD_STATE, "sort": GL_SORT,
                             "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        # Lint the project's committed .gitlab-ci.yml (GET, unlike glab ci
        # lint's POST of local content). dry_run only simulates pipeline
        # creation; the result has the merged YAML and jobs, no CI variables.
        # ref is the deprecated spelling of content_ref/dry_run_ref.
        registries._r(f"{base}/ci/lint",
                      query={"dry_run": GL_BOOL, "include_jobs": GL_BOOL,
                             "ref": GL_REF, "content_ref": GL_REF, "dry_run_ref": GL_REF},
                      allow_percent=True),
        registries._r(f"{base}/jobs/{GL_ID}", allow_percent=True),
        registries._r(f"{base}/jobs/{GL_ID}/trace", allow_percent=True),
        # glab ci artifact / job artifact <ref> <job>; the ref is sent unescaped.
        registries._r(f"{base}/jobs/artifacts/{GL_REF}/download",
                      query={"job": GL_FILTER_TEXT}, allow_percent=True),
        # glab ci status/trace list external jobs of a pipeline's commit.
        registries._r(f"{base}/repository/commits/{GL_SHA}/statuses",
                      query={"all": GL_BOOL, "per_page": GL_PER_PAGE, "page": GL_PAGE},
                      allow_percent=True),
        registries._r(f"{base}/repository/tree",
                      query={"ref": GL_REF, "path": GL_PATH, "per_page": GL_PER_PAGE,
                             "page": GL_PAGE},
                      allow_percent=True),
        registries._r(f"{base}/repository/blobs/{GL_SHA}", allow_percent=True),
        # The project's language breakdown (percentages only).
        registries._r(f"{base}/languages", allow_percent=True),
    ]

    if group_id is not None:
        # glab repo list -g / repo clone -g: the projects of a scoped group or
        # one of its subgroups. GitLab's default with_shared=true also lists
        # projects from elsewhere that were shared with the group (metadata
        # only; their content stays out of scope).
        rules.append(registries._r(
            f"/api/v4/groups/{group_id}/projects",
            query={"include_subgroups": GL_BOOL, "archived": GL_BOOL,
                   "with_shared": GL_BOOL, "owned": GL_BOOL, "starred": GL_BOOL,
                   "simple": GL_BOOL, "active": GL_BOOL,
                   "with_merge_requests_enabled": GL_BOOL,
                   "with_issues_enabled": GL_BOOL,
                   "visibility": "public|internal|private",
                   "search": GL_FILTER_TEXT,
                   # a language name: Go, C++, C#, Objective-C, Vim Script, ...
                   "with_programming_language": r"[A-Za-z0-9 +#._'-]{1,64}",
                   "order_by": "id|name|path|created_at|updated_at|last_activity_at"
                               "|similarity|star_count",
                   "sort": GL_SORT, "per_page": GL_PER_PAGE, "page": GL_PAGE},
            allow_percent=True))
        # glab iteration list -g: a scoped group's iterations; ancestors'
        # iterations with include_ancestors, subgroups' with
        # include_descendants.
        rules.append(registries._r(f"/api/v4/groups/{group_id}/iterations",
                                   query=GL_ITERATION_QUERY, allow_percent=True))

    request_headers = {"private-token"}
    if flags.get("write"):
        request_headers.add("content-type")
        write_kwargs = {**_WRITE_BODY, "allow_percent": True}
        rules += [
            registries._r(f"{base}/issues", methods=["POST"], **write_kwargs),
            registries._r(f"{base}/issues/{GL_IID}", methods=["PUT"], **write_kwargs),
            registries._r(f"{base}/issues/{GL_IID}/notes", methods=["POST"], **write_kwargs),
            registries._r(f"{base}/merge_requests", methods=["POST"], **write_kwargs),
            registries._r(f"{base}/merge_requests/{GL_IID}", methods=["PUT"], **write_kwargs),
            # glab issue subscribe/unsubscribe and --time-estimate/--time-spent;
            # the reset and subscribe calls carry no body.
            registries._r(f"{base}/issues/{GL_IID}/(?:subscribe|unsubscribe)",
                          methods=["POST"], allow_percent=True),
            registries._r(f"{base}/issues/{GL_IID}/(?:time_estimate|add_spent_time)",
                          methods=["POST"], **write_kwargs),
            registries._r(f"{base}/issues/{GL_IID}/(?:reset_time_estimate|reset_spent_time)",
                          methods=["POST"], allow_percent=True),
            # glab ci lint / ci config compile: validation only, but the
            # body carries the whole CI config, so it's gated with the writes.
            registries._r(f"{base}/ci/lint", methods=["POST"], **write_kwargs),
        ]

    # Numeric project IDs (/api/v4/projects/1901/...) are checked as the
    # project path they resolve to; see gitlab_resolver.py.
    return {host: {"rules": rules, "request_headers": sorted(request_headers),
                   "path_resolver": GitLabProjectResolver(host)}}


SERVICE_PRESETS = {
    # Package registries: restricted read-only rule sets, no credential.
    **{name: ServicePreset(name=name, hosts=dict(hosts))
       for name, hosts in registries.PRESETS.items()},

    # GitHub CLI (gh) against github.com. gh sends
    # `Authorization: token <t>` on REST calls to api.github.com.
    #
    # No `hosts` entry: api.github.com is reachable only through
    # scope_template below. Config.from_data requires every entry to supply
    # either `scope:` (compiled through scope_template) or the explicit,
    # logged `unrestricted: true` opt-out -- there is no default-open path.
    "github": ServicePreset(
        name="github",
        credential=CredentialSpec(
            header="Authorization",
            value_template="token {token}",
            on_host="api.github.com",
            fake_prefix="ghp_",
            fake_length=40,   # ghp_ + 36 chars, like a real classic PAT
        ),
        scope_params=(
            ScopeParam("repos", rf"{GH_OWNER}/{GH_REPO}"),   # exact owner/repo
            ScopeParam("orgs", GH_OWNER),                    # every repo under an org
        ),
        scope_flags=(
            ScopeFlag("write", "allow issue/PR/comment writes"),
            ScopeFlag("graphql", "allow POST /graphql — UNSCOPED", unscoped=True),
        ),
        scope_template=_github_rules,
    ),

    # GitLab CLI (glab) against a self-hosted instance; the entry supplies the
    # host. glab (go-gitlab) sends `PRIVATE-TOKEN: <t>`, no value prefix.
    #
    # See the github preset's comment above: the operator-supplied host is
    # scoped through scope_template by default, same as github; there is no
    # `hosts` entry granting it blanket access.
    "gitlab": ServicePreset(
        name="gitlab",
        host_param=ScopeParam("host", r"[A-Za-z0-9.-]{1,253}", list=False, required=True),
        credential=CredentialSpec(
            header="PRIVATE-TOKEN",
            value_template="{token}",
            fake_prefix="glpat-",
            fake_length=26,   # glpat- + 20 chars, like a real PAT
        ),
        scope_params=(
            ScopeParam("projects", rf"{GL_SEG}(?:/{GL_SEG}){{1,10}}"),  # nested subgroups
            ScopeParam("groups", rf"{GL_SEG}(?:/{GL_SEG}){{0,9}}"),
        ),
        scope_flags=(
            ScopeFlag("write", "allow issue/MR/note writes"),
        ),
        scope_template=_gitlab_rules,
    ),
}
