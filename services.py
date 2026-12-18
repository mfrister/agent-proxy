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
# A path segment GitLab requires as `[^/]+` (repository file path, tag name):
# GL_SEG pieces joined only by the spelled-out encoded separator, never a
# literal '/' (GitLab would not route it) and never a free '%' (see above).
GL_ENC_PATH = rf"{GL_SEG}(?:%2[fF]{GL_SEG}){{0,20}}"
# A protected branch/tag name: the same, plus '*' for wildcard rules such as
# release-* (GitLab looks the name up literally).
GL_PROTECTED_NAME = r"[A-Za-z0-9._*-]{1,100}(?:%2[fF][A-Za-z0-9._*-]{1,100}){0,20}"
GL_DISCUSSION_ID = r"[0-9a-f]{40}"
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
# search scope of the issue and MR lists
GL_SEARCH_IN = r"title|description|title,description|description,title"
GL_MILESTONE_WILDCARD = "Any|None|Upcoming|Started"
GL_ISSUE_TYPE = r"issue|incident|test_case|task"
# Branch/tag list search: a name fragment with GitLab's optional ^/$ anchors
# (it is not a regex). Branch/tag names only, so no spaces.
GL_REF_SEARCH = r"\^?[A-Za-z0-9._/-]{1,100}\$?"
# Changelog version (GitLab's unbounded_semver_regex, with bounded parts).
GL_SEMVER = (r"\d{1,9}\.\d{1,9}\.\d{1,9}"
             r"(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?")
GL_DATE_OR_TIMESTAMP = rf"\d{{4}}-\d{{2}}-\d{{2}}|{GL_TIMESTAMP}"
GL_ARCHIVE_FORMAT = r"bz2|gz|tar|tar\.bz2|tar\.gz|tb2|tbz|tbz2|tgz|zip"
# Query vocabularies for _gitlab_rules: each rule's query is the merge of a
# few of these (plus rule-specific keys); _gl_query refuses to merge two
# parts that name the same key, so a vocabulary can't silently override
# (and widen) another rule's grammar.
GL_Q_PAGE = {"per_page": GL_PER_PAGE, "page": GL_PAGE}
GL_Q_SORT = {"sort": GL_SORT}
GL_Q_UNIDIFF = {"unidiff": GL_BOOL}
GL_Q_CREATED = {"created_after": GL_TIMESTAMP, "created_before": GL_TIMESTAMP}
GL_Q_UPDATED = {"updated_after": GL_TIMESTAMP, "updated_before": GL_TIMESTAMP}
GL_PIPELINE_SCOPE = "running|pending|finished|branches|tags"
# Note lists: oldest/newest first, by creation or last edit; activity_filter
# keeps only comments or only system notes.
GL_ACTIVITY_FILTER = "all_notes|only_comments|only_activity"
GL_Q_NOTE_LIST = {**GL_Q_SORT, "order_by": "created_at|updated_at",
                  "activity_filter": GL_ACTIVITY_FILTER}
# An emoji name (thumbsup, +1, ...), or GitLab's None/Any wildcards.
GL_EMOJI = r"[a-z0-9_+-]{1,64}|None|Any"
# A keyset cursor: urlsafe base64 of a small JSON object (GitLab caps it
# at 1024 characters). Opaque, so residual risk #6.
GL_CURSOR = r"[A-Za-z0-9_-]{1,1024}={0,2}"
# The issue list's keyset paging.
GL_Q_ISSUE_KEYSET = {"pagination": "keyset", "cursor": GL_CURSOR}
# Issue filters GitLab takes on both the list and issues_statistics. Each one
# only narrows within the project: an epic or iteration id may name an object
# elsewhere, but GitLab still filters this project's issues by it.
GL_Q_ISSUE_COUNT_FILTERS = {
    "in": GL_SEARCH_IN, "search": GL_TEXT,
    "labels": GL_LABELS, "not[labels]": GL_LABELS,
    "milestone": GL_TEXT, "not[milestone]": GL_TEXT,
    "milestone_id": GL_MILESTONE_WILDCARD, "not[milestone_id]": GL_MILESTONE_WILDCARD,
    "iids[]": GL_IID, "not[iids][]": GL_IID,
    "confidential": GL_BOOL, "my_reaction_emoji": GL_EMOJI,
    "iteration_id": GL_ID, "not[iteration_id]": GL_ID,
    "iteration_title": GL_FILTER_TEXT, "not[iteration_title]": GL_FILTER_TEXT,
    "assignee_id": rf"{GL_ID}|None|Any", "not[assignee_id]": GL_ID,
    "author_id": GL_ID, "not[author_id]": GL_ID,
    "weight": r"\d{1,4}|None|Any", "not[weight]": r"\d{1,4}",
    "epic_id": rf"{GL_ID}|None|Any",
    # GitLab lowercases the value; the proxy takes only the lowercase form.
    "health_status": "on_track|needs_attention|at_risk|none|any",
    **GL_Q_CREATED, **GL_Q_UPDATED}
# glab issue list always sends in/order_by/sort; its filter flags are among
# the count filters above. Paging (offset or keyset) is not included.
GL_Q_ISSUE_FILTERS = {"state": GL_STATE, "order_by": GL_ISSUE_ORDER, **GL_Q_SORT,
                      "issue_type": GL_ISSUE_TYPE,
                      "due_date": "0|any|today|tomorrow|overdue|week|month"
                                  "|next_month_and_previous_two_weeks",
                      "with_labels_details": GL_BOOL,
                      **GL_Q_ISSUE_COUNT_FILTERS}
# glab mr view/note/... without an IID resolve the checked-out (or named)
# branch's MR via source_branch; glab mr list's filter flags follow.
# --author/--assignee/--reviewer by username need the denied /users lookup,
# so only @me (via /user) and @any get here. source_project_id only narrows
# (GitLab lists MRs targeting this project either way); not[source_branch]
# and not[target_branch] aren't declared by GitLab, and
# with_merge_status_recheck makes GitLab recompute mergeability (which
# writes the merge ref), so all three stay out. Paging is not included.
GL_Q_MR_FILTERS = {"state": GL_STATE,
                   "source_branch": GL_REF, "target_branch": GL_REF,
                   "source_project_id": GL_ID,
                   "order_by": GL_MR_ORDER, **GL_Q_SORT,
                   "search": GL_FILTER_TEXT, "in": GL_SEARCH_IN,
                   "milestone": GL_FILTER_TEXT, "not[milestone]": GL_FILTER_TEXT,
                   "environment": GL_FILTER_TEXT,
                   "labels": GL_FILTER_LABELS, "not[labels]": GL_FILTER_LABELS,
                   "with_labels_details": GL_BOOL,
                   "wip": "yes|no", "draft": GL_BOOL, "scope": "assigned_to_me",
                   "iids[]": GL_IID, "view": "simple",
                   "author_id": GL_ID, "not[author_id]": GL_ID,
                   "assignee_id": rf"{GL_ID}|Any", "not[assignee_id]": GL_ID,
                   "reviewer_id": rf"{GL_ID}|Any", "not[reviewer_id]": GL_ID,
                   **GL_Q_CREATED, **GL_Q_UPDATED,
                   "merged_after": GL_TIMESTAMP, "merged_before": GL_TIMESTAMP,
                   "deployed_after": GL_TIMESTAMP,
                   "deployed_before": GL_TIMESTAMP}
# glab iteration list (and its board/planning lookups): iteration metadata
# only -- title, description, dates, owning group id.
GL_ITERATION_QUERY = {"state": "opened|upcoming|current|closed|all",
                      "search": GL_FILTER_TEXT,
                      "include_ancestors": GL_BOOL, "include_descendants": GL_BOOL,
                      **GL_Q_UPDATED, **GL_Q_PAGE}

# ── CI and project-level reads ──
# A job's status, for the project job list's scope filter.
GL_JOB_STATE = rf"{GL_BUILD_STATE}|waiting_for_callback"
# A path inside a job's artifacts archive (also a wiki slug): non-empty
# GL_SEG pieces joined by '/' or an explicit %2F, as GL_PATH.
GL_NONEMPTY_PATH = rf"{GL_SEG}(?:(?:/|%2[fF]){GL_SEG}){{0,20}}"
# Report types a job's artifacts can be downloaded by. Left out: dotenv
# (the variables a job exported, often secrets), secret_detection (its
# findings quote the secrets), and dast/api_fuzzing (their evidence holds
# the scanner's requests, including any credentials it was given).
GL_ARTIFACT_FILE_TYPE = (r"archive|accessibility|cobertura|jacoco|codequality|"
                         r"container_scanning|dependency_scanning|junit|"
                         r"license_scanning|lsif|metrics|performance|"
                         r"browser_performance|load_performance|sast|requirements|"
                         r"requirements_v2|cluster_image_scanning|cyclonedx|sarif")
GL_DATE = r"\d{4}-\d{2}-\d{2}"
# A label's ID or title as one path segment (GitLab doesn't route a literal
# '/' there): the label characters, with space, '/' and ':' allowed only as
# their explicit percent-encodings, never a free '%'.
GL_LABEL_SEG = r"(?:[A-Za-z0-9_.:;@!'()&+-]|%20|%2[fF]|%3[aA]){1,255}"
# Event::ACTIONS keys and Event.target_types (lowercase, as GitLab takes them).
GL_EVENT_ACTION = (r"created|updated|closed|reopened|pushed|commented|merged|"
                   r"joined|left|destroyed|expired|approved|transferred")
GL_EVENT_TARGET = r"issue|milestone|merge_request|note|project|snippet|user|wiki|design"
# Project search: a search term of the GL_FILTER_TEXT kind plus a few
# characters code searches use. Never a regex (regex=true is denied). No
# ';': Rack 2 also splits a query on ';', so "x;regex=true" would reach
# GitLab as a second parameter the proxy never checked.
GL_SEARCH_TERM = r"[A-Za-z0-9 _.,:#@!?'()&+/=*\"<>\[\]{}|~^$-]{1,100}"
# Every project search scope but work_items (its entity carries widgets that
# can name work items in other projects).
GL_SEARCH_SCOPE = r"issues|merge_requests|milestones|notes|wiki_blobs|commits|blobs|users"

# The milestone list (project or group). include_ancestors (and its pre-16.7
# spelling include_parent_milestones) adds the parent groups' milestones:
# metadata only, accepted. The group list's include_descendants is not
# here: it also pulls in milestones of projects shared into the group.
GL_Q_MILESTONE_LIST = {
    "title": GL_TEXT, "state": "active|closed|all",
    "include_parent_milestones": GL_BOOL, "include_ancestors": GL_BOOL,
    "iids[]": GL_IID, "search": GL_FILTER_TEXT, "search_title": GL_FILTER_TEXT,
    "containing_date": GL_DATE_OR_TIMESTAMP,
    "start_date": GL_DATE_OR_TIMESTAMP, "end_date": GL_DATE_OR_TIMESTAMP,
    "sort": "due_date_asc|due_date_desc|start_date_asc|start_date_desc"
            "|name_asc|name_desc|created_asc|created_desc"
            "|updated_asc|updated_desc"}
# Group label lookups: ancestor labels (GitLab's default) are metadata, as on
# the project label routes; descendant groups and their projects stay inside
# the scoped subtree.
GL_Q_GROUP_LABEL_SCOPE = {"include_ancestor_groups": GL_BOOL,
                          "include_descendant_groups": GL_BOOL,
                          "only_group_labels": GL_BOOL}
# subgroups and descendant_groups. GitLab keeps its parent filter whatever
# owned/min_access_level pick as the base set. Left out: all_available (with
# the namespaces_advanced_groups_finder flag the list goes through a search
# backend whose parent filter wasn't verified), top_level_only (GitLab drops the parent and lists every top-level group the
# token can see), statistics, custom_attributes, with_custom_attributes and
# repository_storage (admin-only or an unbounded object).
GL_Q_SUBGROUPS = {"archived": GL_BOOL, "active": GL_BOOL,
                  "owned": GL_BOOL,
                  "visibility": "public|internal|private",
                  "order_by": "name|path|id|similarity", **GL_Q_SORT,
                  "min_access_level": "10|15|20|25|30|40|50",
                  "search": GL_FILTER_TEXT, "skip_groups[]": GL_ID,
                  "marked_for_deletion_on": GL_DATE}


# ── Work items (/-/work_items) ──
def _gl_list(item: str, max_items: int) -> str:
    """A comma-separated list of 1..max_items values matching `item`."""
    return rf"(?:{item})(?:,(?:{item})){{0,{max_items - 1}}}"


# Work item collections page by cursor only (GitLab rejects `page` and
# any pagination other than keyset).
GL_Q_WI_PAGE = {"cursor": GL_CURSOR, "per_page": GL_PER_PAGE}
# `features=` payloads: every one but hierarchy (the parent work item, often
# in another project or an ancestor group, with its title, reference and
# namespace) and start_and_due_date (EE: the child item or milestone the
# dates are rolled up from, which can sit anywhere). milestone, iteration
# and custom_fields can show ancestor-group milestones, iterations and
# custom field definitions (metadata, residual risk #8). GitLab strips and
# lowercases each name; the proxy takes only the exact lowercase names with
# a bare ',' between them, so no case, whitespace or other spelling of an
# excluded name gets through.
GL_WI_FEATURES = (
    "description", "assignees", "labels", "milestone", "designs",
    "time_tracking", "error_tracking", "award_emoji", "development",
    "notifications", "color", "progress", "iteration", "health_status",
    "weight", "requirement_legacy", "status", "verification_status",
    "linked_items", "agent_plan", "custom_fields")
# `fields=`: every base field but external_author (a Service Desk author's
# e-mail address), create_note_email (embeds the user's incoming-email
# token) and moved_to_id, moved_to_work_item_url and
# duplicated_to_work_item_url (another work item, usually elsewhere).
GL_WI_FIELDS = (
    "id", "global_id", "iid", "title", "state", "confidential", "imported",
    "hidden", "lock_version", "created_at", "updated_at", "closed_at",
    "title_html", "author", "closed_by", "work_item_type", "namespace",
    "reference", "web_url", "web_path", "user_permissions",
    "user_discussions_count", "has_children", "features")
GL_Q_WI_SHOW = {"features": _gl_list("|".join(GL_WI_FEATURES), len(GL_WI_FEATURES)),
                "fields": _gl_list("|".join(GL_WI_FIELDS), len(GL_WI_FIELDS))}
GL_IDS = _gl_list(GL_ID, 100)
GL_USERNAMES = _gl_list(GL_USERNAME, 20)
GL_WI_TYPE_NAMES = _gl_list(r"[A-Za-z0-9 _-]{1,64}", 10)
GL_RELEASE_TAGS = _gl_list(r"[A-Za-z0-9._/+-]{1,100}", 20)
GL_WI_EMOJI = rf"{GL_EMOJI}|NONE|ANY"
# order_by: WorkItems::SortingKeys (GitLab rejects any its widgets don't
# define).
GL_WI_ORDER = (r"created_at|updated_at|closed_at|title|popularity|priority|"
               r"relative_position|severity|escalation_status|milestone_due|"
               r"label_priority|due_date|start_date|blocking_issues|status|"
               r"weight|health_status")
# The work item list filters (list_params.rb and its EE override). Each
# one only narrows the project's or group's items: ids, parent ids,
# iteration, CRM and custom field ids may name objects elsewhere, but GitLab
# still filters this container's work items by them. Arrays are
# comma-separated strings (milestone_title is a single title).
GL_Q_WI_FILTERS = {
    "ids": GL_IDS, "iids": GL_IDS, "state": "opened|closed|all",
    "work_item_type_ids": GL_IDS, "work_item_type_names": GL_WI_TYPE_NAMES,
    "author_username": GL_USERNAME, "assignee_usernames": GL_USERNAMES,
    "assignee_wildcard_id": "None|Any|Me",
    "label_name": GL_LABELS, "milestone_title": GL_TEXT,
    "milestone_wildcard_id": GL_MILESTONE_WILDCARD,
    "my_reaction_emoji": GL_WI_EMOJI,
    **{f"{what}_{when}": GL_DATE_OR_TIMESTAMP
       for what in ("created", "updated", "closed", "due")
       for when in ("before", "after")},
    "search": GL_FILTER_TEXT, "in": GL_SEARCH_IN,
    "timeframe[start]": GL_DATE, "timeframe[end]": GL_DATE,
    "confidential": GL_BOOL,
    "subscribed": "EXPLICITLY_SUBSCRIBED|EXPLICITLY_UNSUBSCRIBED",
    "parent_ids": GL_IDS, "parent_wildcard_id": "None|Any",
    "include_descendant_work_items": GL_BOOL,
    "release_tag": GL_RELEASE_TAGS, "release_tag_wildcard_id": "None|Any",
    "crm_contact_id": GL_ID, "crm_organization_id": GL_ID,
    "not[assignee_usernames]": GL_USERNAMES, "not[author_username]": GL_USERNAMES,
    "not[label_name]": GL_LABELS, "not[milestone_title]": GL_TEXT,
    "not[milestone_wildcard_id]": "Started|Upcoming",
    "not[my_reaction_emoji]": GL_WI_EMOJI, "not[parent_ids]": GL_IDS,
    "not[release_tag]": GL_RELEASE_TAGS, "not[work_item_type_ids]": GL_IDS,
    "not[work_item_type_names]": GL_WI_TYPE_NAMES,
    "or[assignee_usernames]": GL_USERNAMES, "or[author_usernames]": GL_USERNAMES,
    "or[label_names]": GL_LABELS,
    # EE
    "iteration_id": GL_ID, "iteration_wildcard_id": "None|Any|Current",
    "iteration_cadence_id": GL_IDS,
    "health_status_filter": "none|any|on_track|needs_attention|at_risk",
    "weight": r"\d{1,4}|none|any", "weight_wildcard_id": "None|Any",
    "custom_field[][custom_field_id]": GL_ID,
    "custom_field[][custom_field_name]": GL_FILTER_LABEL,
    "custom_field[][selected_option_ids]": _gl_list(GL_ID, 20),
    "custom_field[][selected_option_values]": GL_FILTER_LABELS,
    "status[id]": GL_ID, "status[name]": GL_FILTER_LABEL,
    "verification_status_widget[verification_status]": "passed|failed|missing",
    "not[iteration_id]": GL_ID, "not[iteration_wildcard_id]": "None|Any|Current",
    "not[health_status_filter]": _gl_list("on_track|needs_attention|at_risk", 3),
    "not[weight]": r"\d{1,4}|none|any"}
# The group list's subtree switches. include_ancestors stays out: GitLab
# then searches from the root ancestor and lists the ancestor groups' items.
GL_Q_WI_GROUP = {"include_descendants": GL_BOOL, "include_archived": GL_BOOL}

_WRITE_BODY = dict(allow_body=True, max_body_bytes=65_536,
                    content_types=["application/json"])

# A multipart file upload (glab issue --attach), up to 10 MiB: GitLab's own
# limit is larger, and mitmproxy buffers the whole body.
_UPLOAD_BODY = dict(allow_body=True, max_body_bytes=10 * 1024 * 1024,
                    content_types=["multipart/form-data"])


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


def _gl_query(*parts: dict) -> dict | None:
    """Merge query vocabularies into one rule's query dict (None if empty).

    A key named by two parts is an error rather than last-one-wins, so
    adding a vocabulary to a rule can never quietly replace a stricter
    grammar for the same parameter.
    """
    merged: dict = {}
    for part in parts:
        clash = merged.keys() & part.keys()
        if clash:
            raise ValueError(f"query keys given twice: {sorted(clash)}")
        merged.update(part)
    return merged or None


@dataclass(frozen=True)
class _GLScope:
    """Rule builder for one scoped GitLab API prefix (a project or group).

    `prefix` already contains a %2F-encoded path, so every rule sets
    allow_percent=True; `sub` is appended to it verbatim (a regex fragment
    starting with '/', or "" for the prefix itself).
    """
    prefix: str

    def get(self, sub: str = "", *query: dict) -> dict:
        """GET/HEAD on prefix+sub; `query` parts are merged by _gl_query."""
        return registries._r(self.prefix + sub, query=_gl_query(*query),
                             allow_percent=True)

    def write(self, sub: str, method: str = "POST", body: bool = True) -> dict:
        """One write method on prefix+sub, no query. With body=True the
        request may carry a JSON body up to 64 KiB (_WRITE_BODY); with
        body=False it must carry none. Only add these under flags["write"].
        """
        return registries._r(self.prefix + sub, methods=[method], allow_percent=True,
                             **(_WRITE_BODY if body else {}))

    def noteable_reads(self, noteable: str, *, notes: tuple | None = (GL_Q_NOTE_LIST,),
                       discussions: tuple = (), award_emoji: bool = True,
                       events: tuple = (), paging: dict = GL_Q_PAGE,
                       discussion_notes: tuple = ()) -> list[dict]:
        """GET/HEAD rules for the comment family of one noteable (an issue,
        MR, commit, ...); prefix+noteable is the noteable itself.

        - discussions: the list, with these query parts plus paging; one
          discussion, its notes (with the discussion_notes query parts),
          and one of its notes;
        - notes (None: no notes routes): the list, with these query parts
          plus paging, and one note;
        - award_emoji: the noteable's award emoji and, with notes, each
          note's: a list (paging) and one award;
        - events: resource event kinds ("label", "state", ...), each as
          resource_{kind}_events: a list (paging) and one event.
        `paging` is the list routes' paging vocabulary. Single objects take
        no query.
        """
        n = noteable
        disc = f"{n}/discussions/{GL_DISCUSSION_ID}"
        rules = [self.get(f"{n}/discussions", *discussions, paging),
                 self.get(disc), self.get(f"{disc}/notes", *discussion_notes),
                 self.get(f"{disc}/notes/{GL_ID}")]
        awardables = [n]
        if notes is not None:
            rules += [self.get(f"{n}/notes", *notes, paging),
                      self.get(f"{n}/notes/{GL_ID}")]
            awardables.append(f"{n}/notes/{GL_ID}")
        if award_emoji:
            for a in awardables:
                rules += [self.get(f"{a}/award_emoji", paging),
                          self.get(f"{a}/award_emoji/{GL_ID}")]
        if events:
            kinds = "|".join(events)
            rules += [self.get(f"{n}/resource_(?:{kinds})_events", paging),
                      self.get(f"{n}/resource_(?:{kinds})_events/{GL_ID}")]
        return rules

    def noteable_writes(self, noteable: str, *, notes: bool = True,
                        resolve: bool = True, award_emoji: bool = False) -> list[dict]:
        """Comment writes on one noteable (prefix+noteable), JSON bodies
        only (_WRITE_BODY). Only add these under flags["write"].

        - always: start a discussion (POST discussions), reply to one (POST
          discussions/{id}/notes), edit or resolve a reply (PUT
          discussions/{id}/notes/{note_id});
        - resolve: resolve a whole discussion (PUT discussions/{id}), where
          GitLab has the route (issues, MRs, work items; not commits);
        - notes: POST notes and PUT notes/{id} (commits have none: their
          notes are the comments route);
        - award_emoji: POST award_emoji on the noteable and on each note.
        No DELETE. GitLab runs quick actions in every comment body; the
        body isn't inspected (see the docs' residual risks).
        """
        n = noteable
        disc = f"{n}/discussions/{GL_DISCUSSION_ID}"
        rules = [self.write(f"{n}/discussions", "POST"),
                 self.write(f"{disc}/notes", "POST"),
                 self.write(f"{disc}/notes/{GL_ID}", "PUT")]
        if resolve:
            rules.append(self.write(disc, "PUT"))
        if notes:
            rules += [self.write(f"{n}/notes", "POST"),
                      self.write(f"{n}/notes/{GL_ID}", "PUT")]
        if award_emoji:
            rules.append(self.write(f"{n}(?:/notes/{GL_ID})?/award_emoji", "POST"))
        return rules

    def work_item_reads(self, *list_query: dict) -> list[dict]:
        """GET/HEAD rules for the scope's work items (prefix+/-/work_items),
        the experimental REST API GitLab hides from its OpenAPI spec. Every
        route but the list needs the work_item_rest_api feature flag.
        `list_query` adds container-specific list parameters.

        Left out, since their items can be in other projects or groups (or
        hold e-mail addresses): children, linked_items,
        closing_merge_requests, related_merge_requests, current_user_todos
        (the to-do's target is the full issue entity) and
        email_participants. Create, update and delete are left out too:
        the response renders whatever features the body's `features` keys
        name, hierarchy included, and the body isn't inspected.
        """
        wi = f"/-/work_items/{GL_IID}"
        return [
            self.get("/-/work_items", GL_Q_WI_FILTERS, GL_Q_WI_SHOW, GL_Q_WI_PAGE,
                     {"order_by": GL_WI_ORDER, "pagination": "keyset"},
                     GL_Q_SORT, *list_query),
            self.get(wi, GL_Q_WI_SHOW),
            # Comments: system notes can name other projects' objects in
            # their text (residual risk #7). Work items have no
            # award_emoji/{id} and no award emoji on notes.
            *self.noteable_reads(wi, discussions=(GL_Q_SORT,
                                                  {"activity_filter": GL_ACTIVITY_FILTER}),
                                 award_emoji=False, paging=GL_Q_WI_PAGE,
                                 discussion_notes=(GL_Q_WI_PAGE,)),
            self.get(f"{wi}/award_emoji", GL_Q_WI_PAGE),
            # Branches of the item's own project that mention it (empty for
            # group items), and its Zoom links (which may carry a meeting
            # passcode).
            self.get(f"{wi}/(?:related_branches|linked_resources)", GL_Q_WI_PAGE),
        ]


def _gitlab_rules(escaped: dict, flags: dict, host: str | None) -> dict:
    """Curated read-only (plus opt-in write) rules for a self-hosted GitLab's
    /api/v4, scoped to {id} = the %2F-encoded project path. Every scoped
    rule needs allow_percent=True since {id} always contains a literal '%';
    _GLScope sets it.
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
    p = _GLScope(f"/api/v4/projects/{project_id}")
    mr = f"/merge_requests/{GL_IID}"
    issue = f"/issues/{GL_IID}"
    commit = f"/repository/commits/{GL_SHA}"

    rules = [
        # The token's own user: glab calls this on `auth login`/`auth status`
        # and to resolve `--assignee=@me` (lookups by username go to the
        # denied /users). Fixed path, no query, GET/HEAD only, and
        # it returns the token owner rather than any project data.
        registries._r("/api/v4/user"),
        # glab issue create fetches the project with these flags first.
        p.get("", {"license": GL_BOOL, "statistics": GL_BOOL,
                   "with_custom_attributes": GL_BOOL}),

        # ── Repository ──
        p.get(f"/repository/files/{GL_PATH}", {"ref": GL_REF}),
        # Raw file and blame. GitLab routes the file path only %2F-encoded.
        # lfs=true serves the LFS object this repo's pointer names, after
        # GitLab checks that this project may access it.
        p.get(f"/repository/files/{GL_ENC_PATH}/raw", {"ref": GL_REF, "lfs": GL_BOOL}),
        p.get(f"/repository/files/{GL_ENC_PATH}/blame",
              {"ref": GL_REF, "range[start]": r"[1-9][0-9]{0,6}",
               "range[end]": r"[1-9][0-9]{0,6}"}),
        # Commit history; the filters narrow it by time, file, author name or
        # email (free text), and widen it at most to every in-project ref.
        p.get("/repository/commits",
              {"ref_name": GL_REF, "since": GL_TIMESTAMP,
               "until": GL_TIMESTAMP, "path": GL_PATH,
               "author": GL_FILTER_TEXT, "all": GL_BOOL,
               "with_stats": GL_BOOL, "first_parent": GL_BOOL,
               "trailers": GL_BOOL, "order": "default|topo"},
              GL_Q_PAGE),
        # One commit and what hangs off it. Hex SHAs only: some of these
        # routes would also resolve a revision expression in the segment.
        p.get(commit, {"stats": GL_BOOL}),
        p.get(f"{commit}/diff", GL_Q_UNIDIFF, GL_Q_PAGE),
        p.get(f"{commit}/refs", {"type": "branch|tag|all"}, GL_Q_PAGE),
        p.get(f"{commit}/comments", GL_Q_PAGE),
        p.get(f"{commit}/sequence", {"first_parent": GL_BOOL}),
        # The signer's key id/UID or public key, as recorded on the commit.
        p.get(f"{commit}/signature"),
        # MRs targeting this project that contain the commit (GitLab's finder
        # is limited to this project; a fork source shows only as an id).
        # GitLab doesn't validate state, so the proxy does.
        p.get(f"{commit}/merge_requests", {"state": "opened|closed|locked|merged"},
              GL_Q_PAGE),
        # Commit discussions, read-only (a commit's notes are its comments
        # above).
        *p.noteable_reads(commit, notes=None, award_emoji=False),
        # Commits and diff between two refs/SHAs of the project. from_project_id
        # (compare against another project's ref) stays out: it would read
        # that project's history and diffs.
        p.get("/repository/compare",
              {"from": GL_REF, "to": GL_REF, "straight": GL_BOOL}, GL_Q_UNIDIFF),
        # Two refs of the project: changed paths, per-file stats, ahead/behind
        # counts (all three behind feature flags GitLab ships disabled, so
        # usually 404), and their merge base. max_count=0 would mean
        # unlimited, so it's capped.
        p.get("/repository/changed_paths",
              {"from": GL_REF, "to": GL_REF, "find_renames": GL_BOOL}, GL_Q_PAGE),
        p.get("/repository/diff_stats", {"from": GL_REF, "to": GL_REF}, GL_Q_PAGE),
        p.get("/repository/diverging_commits",
              {"from": GL_REF, "to": GL_REF, "max_count": r"[1-9][0-9]{0,3}"}),
        p.get("/repository/merge_base", {"refs[]": GL_REF}),
        # The branch list's regex filter stays out: an arbitrary RE2
        # expression can't be bounded to a grammar.
        p.get("/repository/branches",
              {"search": GL_REF_SEARCH, "sort": "name_asc|updated_asc|updated_desc",
               "page_token": GL_REF},
              GL_Q_PAGE),
        p.get(f"/repository/branches/{GL_REF}"),
        # Tags carry their release notes (this project's releases only).
        p.get("/repository/tags",
              {"order_by": "name|updated|version", "search": GL_REF_SEARCH,
               "page_token": GL_REF},
              GL_Q_SORT, GL_Q_PAGE),
        p.get(f"/repository/tags/{GL_ENC_PATH}"),
        p.get(f"/repository/tags/{GL_ENC_PATH}/signature"),
        # Git author names and e-mails with commit counts, as in the history.
        p.get("/repository/contributors",
              {"ref": GL_REF, "order_by": "email|name|commits"}, GL_Q_SORT, GL_Q_PAGE),
        # Changelog preview, built from this project's config, commits and
        # MRs (Markdown in JSON, or plain with .txt). The POST, which
        # commits the changelog, stays out.
        p.get(r"/repository/changelog(?:\.txt)?",
              {"version": GL_SEMVER, "from": GL_SHA, "to": GL_REF,
               "date": GL_DATE_OR_TIMESTAMP, "trailer": r"[A-Za-z0-9-]{1,64}",
               "config_file": GL_PATH, "config_file_ref": GL_REF}),
        # Source archive of a ref, optionally of a subdirectory. exclude_paths
        # stays out (not needed; one more free list).
        p.get(rf"/repository/archive(?:\.(?:{GL_ARCHIVE_FORMAT}))?",
              {"sha": GL_REF, "format": GL_ARCHIVE_FORMAT, "path": GL_PATH}),
        # Protection rules and who may push/merge/create: access levels and
        # the ids (and display names) of users, groups and deploy keys.
        # The list includes rules inherited from the top-level group.
        p.get("/protected_branches",
              {"search": r"[A-Za-z0-9._/*-]{1,100}"}, GL_Q_PAGE),
        p.get(f"/protected_branches/{GL_PROTECTED_NAME}"),
        p.get("/protected_tags", GL_Q_PAGE),
        p.get(f"/protected_tags/{GL_PROTECTED_NAME}"),

        # ── Merge requests ──
        # MRs targeting this project. A fork MR names its source project
        # only by id (source_project_id) and its head SHA.
        p.get("/merge_requests", GL_Q_MR_FILTERS, GL_Q_PAGE),
        # glab mr view sends these flags; other mr commands send none.
        p.get(mr, {"include_diverged_commits_count": GL_BOOL,
                   "render_html": GL_BOOL,
                   "include_rebase_in_progress": GL_BOOL}),
        # glab mr view fetches the approval state on every call and ignores a
        # failure, but client-go retries the proxy's 503 first, stalling it.
        p.get(f"{mr}/approval_state"),
        p.get(f"{mr}/pipelines", GL_Q_PAGE),
        # The MR's change itself (glab mr diff, review): file paths, modes and
        # diff text of this project's MR only, no objects from elsewhere.
        p.get(f"{mr}/raw_diffs"),
        p.get(f"{mr}/diffs", GL_Q_UNIDIFF, GL_Q_PAGE),
        # The MR's commits (ids, messages, authors) and its diff versions
        # (glab mr diff without --raw, and the diff position of glab mr note
        # --file): the same change as the diffs above, nothing from elsewhere.
        p.get(f"{mr}/commits", GL_Q_PAGE),
        p.get(f"{mr}/versions", GL_Q_PAGE),
        p.get(f"{mr}/versions/{GL_ID}", GL_Q_UNIDIFF),
        # Comments (glab mr view --comments sends sort on the discussion
        # list), award emoji and label/milestone/state events. GitLab
        # returns only the notes the token user may read; a system note can
        # still name another project's path and an iid or SHA (no title).
        *p.noteable_reads(mr, discussions=(GL_Q_SORT,),
                          events=("label", "milestone", "state")),
        # Users (participants, reviewers with their review state), time
        # tracking totals, and the approval state in GitLab's older shape
        # (as approval_state above: the approval rules' groups may be groups
        # outside the scope, by name).
        p.get(f"{mr}/participants", GL_Q_PAGE),
        p.get(f"{mr}/reviewers", GL_Q_PAGE),
        p.get(f"{mr}/time_stats"),
        p.get(f"{mr}/approvals"),
        # The token user's own unpublished review comments.
        p.get(f"{mr}/draft_notes"),
        p.get(f"{mr}/draft_notes/{GL_ID}"),
        # Commits of this project added to the MR as context.
        p.get(f"{mr}/context_commits", GL_Q_PAGE),
        # The MR with its diffs (deprecated). The undeclared access_raw_diffs
        # would bypass GitLab's diff size limits, so only unidiff.
        p.get(f"{mr}/changes", GL_Q_UNIDIFF),

        # ── Issues and planning ──
        # Issues of this project. Both lists' entities can embed the issue's
        # epic, which may sit in a group outside the scope (title and
        # group id; see the docs' residual risks).
        p.get("/issues", GL_Q_ISSUE_FILTERS, GL_Q_PAGE, GL_Q_ISSUE_KEYSET),
        p.get("/issues_statistics", GL_Q_ISSUE_COUNT_FILTERS),
        p.get(issue),
        # Comments, award emoji and resource events, as for MRs; iteration
        # and weight events exist for issues only.
        *p.noteable_reads(issue, events=("label", "milestone", "state",
                                         "iteration", "weight")),
        p.get(f"{issue}/participants", GL_Q_PAGE),
        p.get(f"{issue}/time_stats"),
        # MRs that close the issue: GitLab keeps only those targeting this
        # project. related_merge_requests and links (MRs and issues from
        # any project) stay out.
        p.get(f"{issue}/closed_by", GL_Q_PAGE),
        # --milestone <title> on glab issue create/update resolves the title
        # to an id here (include_parent_milestones is the pre-16.7 spelling).
        # The other filters only narrow the list.
        p.get("/milestones", GL_Q_MILESTONE_LIST, GL_Q_UPDATED, GL_Q_PAGE),
        # One project milestone (a group milestone's id is a 404 here) and
        # its issues and MRs: GitLab lists only this project's.
        p.get(f"/milestones/{GL_ID}"),
        p.get(f"/milestones/{GL_ID}/(?:issues|merge_requests)", GL_Q_PAGE),
        # glab iteration list. include_ancestors (glab always sends it) adds
        # the iterations of the project's parent groups, as with milestones.
        p.get("/iterations", GL_ITERATION_QUERY),
        # glab label list (always with_counts=true) and the label picker of
        # glab issue create/update: names, colors, descriptions and counts.
        # GitLab's include_ancestor_groups defaults to true, so the parent
        # groups' labels come along, as with milestones and iterations.
        p.get("/labels", {"with_counts": GL_BOOL}, GL_Q_PAGE),
        # One label by id or title; ancestor-group labels by default, as on
        # the list.
        p.get(f"/labels/{GL_LABEL_SEG}", {"include_ancestor_groups": GL_BOOL}),
        # Issue boards and their lists (labels, milestones and iterations
        # may come from parent groups).
        p.get("/boards", GL_Q_PAGE),
        p.get(f"/boards/{GL_ID}"),
        p.get(f"/boards/{GL_ID}/lists", GL_Q_PAGE),
        p.get(f"/boards/{GL_ID}/lists/{GL_ID}"),

        # ── CI ──
        # glab ci list/get/status/view/trace and job artifact: read-only
        # pipeline and job state. Pipeline variables (ci get --with-variables)
        # stay denied: they can carry trigger-time secrets.
        p.get("/pipelines",
              {"status": GL_BUILD_STATE, "scope": GL_PIPELINE_SCOPE,
               "source": r"[a-z_]{1,40}", "ref": GL_REF, "sha": GL_SHA,
               "yaml_errors": GL_BOOL, "name": GL_FILTER_TEXT,
               "username": GL_USERNAME,
               "order_by": "id|status|ref|updated_at|user_id"},
              GL_Q_UPDATED, GL_Q_SORT, GL_Q_PAGE),
        p.get("/pipelines/latest", {"ref": GL_REF}),
        p.get(f"/pipelines/{GL_ID}"),
        p.get(f"/pipelines/{GL_ID}/jobs",
              {"scope[]": GL_BUILD_STATE, "include_retried": GL_BOOL}, GL_Q_PAGE),
        # Trigger jobs (bridges is the deprecated name). A multi-project
        # trigger's downstream pipeline belongs to another project: its id,
        # ref, sha, status and web_url (with that project's path) come along
        # (user decision; see the docs' residual risks).
        p.get(f"/pipelines/{GL_ID}/(?:bridges|trigger_jobs)", GL_Q_PAGE),
        # The pipeline's parsed test reports: suite and case names, output
        # and stack traces of this pipeline's jobs.
        p.get(f"/pipelines/{GL_ID}/test_report"),
        p.get(f"/pipelines/{GL_ID}/test_report_summary"),
        # glab schedule list. The list omits schedule variables; the
        # single-schedule GET returns them, so it stays denied.
        p.get("/pipeline_schedules", {"scope": "active|inactive"}, GL_Q_PAGE),
        # Pipelines a schedule triggered: plain pipeline objects, without
        # the schedule's variables.
        p.get(f"/pipeline_schedules/{GL_ID}/pipelines",
              {"scope": GL_PIPELINE_SCOPE, "status": GL_BUILD_STATE},
              GL_Q_SORT, GL_Q_PAGE),
        # Lint the project's committed .gitlab-ci.yml (GET, unlike glab ci
        # lint's POST of local content). dry_run only simulates pipeline
        # creation; the result has the merged YAML and jobs, no CI variables.
        # ref is the deprecated spelling of content_ref/dry_run_ref.
        p.get("/ci/lint",
              {"dry_run": GL_BOOL, "include_jobs": GL_BOOL,
               "ref": GL_REF, "content_ref": GL_REF, "dry_run_ref": GL_REF}),
        # The project's jobs. A job names its runner and runner manager
        # (description, version, platform, the manager's IP address), but no
        # variables or tokens. job_token (a credential) and download_mode
        # (direct hands out an object-storage URL) stay out of every
        # artifact route below.
        p.get("/jobs", {"scope": GL_JOB_STATE, "scope[]": GL_JOB_STATE, "ref": GL_REF},
              GL_Q_PAGE),
        p.get(f"/jobs/{GL_ID}"),
        p.get(f"/jobs/{GL_ID}/trace",
              {"byte_offset": r"\d{1,12}", "byte_limit": r"[1-9][0-9]{0,11}"}),
        # glab ci artifact / job artifact <ref> <job>; the ref is sent unescaped.
        p.get(f"/jobs/artifacts/{GL_REF}/download", {"job": GL_FILTER_TEXT}),
        # One file of the latest successful job's archive for a ref.
        p.get(f"/jobs/artifacts/{GL_REF}/raw/{GL_NONEMPTY_PATH}",
              {"job": GL_FILTER_TEXT, "search_recent_successful_pipelines": GL_BOOL}),
        # A job's artifacts: the archive (the default) or one report type,
        # never the dotenv or secret-bearing reports (GL_ARTIFACT_FILE_TYPE);
        # the archive's file listing; one file from the archive.
        p.get(f"/jobs/{GL_ID}/artifacts", {"file_type": GL_ARTIFACT_FILE_TYPE}),
        p.get(f"/jobs/{GL_ID}/artifacts/tree",
              {"path": GL_PATH, "recursive": GL_BOOL}, GL_Q_PAGE),
        p.get(f"/jobs/{GL_ID}/artifacts/{GL_NONEMPTY_PATH}"),
        # Environments and deployments. An environment can name its
        # Kubernetes cluster agent, whose config project may be another
        # project (id, name, path; user decision, see the docs). Neither
        # carries variables or agent tokens. A deployment's MR list stays
        # out: GitLab doesn't check the deployment belongs to this project.
        p.get("/environments",
              {"name": GL_FILTER_TEXT,
               "search": r"[A-Za-z0-9 _.,:;#@!?'()&+/-]{3,100}",
               "states": "available|stopping|stopped"},
              GL_Q_PAGE),
        p.get(f"/environments/{GL_ID}"),
        p.get("/deployments",
              {"order_by": "id|iid|created_at|updated_at|finished_at",
               "finished_after": GL_TIMESTAMP, "finished_before": GL_TIMESTAMP,
               "environment": GL_FILTER_TEXT,
               "status": "created|running|success|failed|canceled|skipped|blocked"},
              GL_Q_UPDATED, GL_Q_SORT, GL_Q_PAGE),
        p.get(f"/deployments/{GL_ID}"),
        # glab ci status/trace list external jobs of a pipeline's commit.
        # GitLab looks pipeline_id up among this commit's pipelines only.
        p.get(f"{commit}/statuses",
              {"all": GL_BOOL, "ref": GL_REF, "stage": GL_FILTER_TEXT,
               "name": GL_FILTER_TEXT, "pipeline_id": GL_ID,
               "order_by": "id|pipeline_id"},
              GL_Q_SORT, GL_Q_PAGE),

        # ── Repository (continued) and project metadata ──
        # Keyset paging only: pagination=none (with recursive) would return
        # a whole tree unpaged. page_token is a tree entry's object id.
        p.get("/repository/tree",
              {"ref": GL_REF, "path": GL_PATH, "recursive": GL_BOOL,
               "pagination": "keyset", "page_token": r"[0-9a-f]{40}"},
              GL_Q_PAGE),
        p.get(f"/repository/blobs/{GL_SHA}"),
        # Hex object ids only: GitLab passes the segment to git as a
        # revision, so rev:path would resolve too.
        p.get(f"/repository/blobs/{GL_SHA}/raw"),
        # The project's language breakdown (percentages only).
        p.get("/languages"),
        # Daily fetch counts of the last 30 days.
        p.get("/statistics"),

        # ── Project: people, activity, releases, wiki, snippets, search ──
        # Members, direct or inherited (/all adds those from parent and
        # invited groups, as users). For an admin or an enterprise group's
        # owner GitLab adds private e-mails and SAML/SCIM identities (see
        # the docs). skip_users stays out, and so does query (it also
        # matches e-mail addresses); user_ids narrows instead.
        # with_saml_identity and show_seat_info stay out too: they add the
        # SAML identity and billing seat data to each member.
        p.get("/members", {"user_ids[]": GL_ID}, GL_Q_PAGE),
        p.get("/members/all", {"user_ids[]": GL_ID, "state": "awaiting|active"},
              GL_Q_PAGE),
        p.get(f"/members/(?:all/)?{GL_ID}"),
        # Users with access to the project (public profile, public e-mail).
        p.get("/users", {"search": GL_FILTER_TEXT}, GL_Q_PAGE),
        # The project's activity feed: rows of this project only.
        p.get("/events",
              {"action": GL_EVENT_ACTION, "target_type": GL_EVENT_TARGET,
               "before": GL_DATE, "after": GL_DATE},
              GL_Q_SORT, GL_Q_PAGE),
        # Releases with their asset links. include_html_description stays
        # out (rendered references can resolve other projects' titles).
        # Release milestones may be parent-group milestones.
        p.get("/releases", {"order_by": "released_at|created_at"},
              GL_Q_UPDATED, GL_Q_SORT, GL_Q_PAGE),
        p.get(f"/releases/{GL_ENC_PATH}"),
        p.get(f"/releases/{GL_ENC_PATH}/assets/links", GL_Q_PAGE),
        p.get(f"/releases/{GL_ENC_PATH}/assets/links/{GL_ID}"),
        # Wiki pages, raw only (render_html stays out, as above); version is
        # a commit SHA of the wiki repository.
        p.get("/wikis", {"with_content": GL_BOOL}),
        p.get(f"/wikis/{GL_NONEMPTY_PATH}", {"version": r"[0-9a-f]{7,64}"}),
        # Project snippets, their content, comments and award emoji.
        # user_agent_detail (admin-only; the author's IP address and user
        # agent) stays out.
        p.get("/snippets", GL_Q_PAGE),
        p.get(f"/snippets/{GL_ID}"),
        p.get(f"/snippets/{GL_ID}/raw"),
        p.get(f"/snippets/{GL_ID}/files/{GL_ENC_PATH}/{GL_ENC_PATH}/raw"),
        *p.noteable_reads(f"/snippets/{GL_ID}"),
        # Search within the project (GitLab forces project_id). Left out:
        # scope=work_items, regex (an unbounded pattern), type[] (work items
        # only), and the undeclared order_by, sort, search_type and
        # include_archived GitLab would still read.
        p.get("/(?:-/)?search",
              {"scope": GL_SEARCH_SCOPE, "search": GL_SEARCH_TERM, "ref": GL_REF,
               "state": "all|opened|closed|merged", "confidential": GL_BOOL,
               "fields[]": "title", "num_context_lines": r"[0-9]{1,2}",
               "source_branch": GL_REF, "target_branch": GL_REF,
               "not[source_branch]": GL_REF, "not[target_branch]": GL_REF,
               "author_username": GL_USERNAME, "not[author_username]": GL_USERNAME,
               "label_name[]": GL_FILTER_LABEL},
              GL_Q_PAGE),

        # ── Work items ──
        *p.work_item_reads(),
    ]

    if group_id is not None:
        g = _GLScope(f"/api/v4/groups/{group_id}")
        rules += [
            # glab repo list -g / repo clone -g: the projects of a scoped group
            # or one of its subgroups. GitLab's default with_shared=true also
            # lists projects from elsewhere that were shared with the group
            # (metadata only; their content stays out of scope).
            g.get("/projects",
                  {"include_subgroups": GL_BOOL, "archived": GL_BOOL,
                   "with_shared": GL_BOOL, "owned": GL_BOOL, "starred": GL_BOOL,
                   "simple": GL_BOOL, "active": GL_BOOL,
                   "with_merge_requests_enabled": GL_BOOL,
                   "with_issues_enabled": GL_BOOL,
                   "visibility": "public|internal|private",
                   "search": GL_FILTER_TEXT,
                   # a language name: Go, C++, C#, Objective-C, Vim Script, ...
                   "with_programming_language": r"[A-Za-z0-9 +#._'-]{1,64}",
                   "order_by": "id|name|path|created_at|updated_at|last_activity_at"
                               "|similarity|star_count"},
                  GL_Q_SORT, GL_Q_PAGE),
            # glab iteration list -g: a scoped group's iterations; ancestors'
            # iterations with include_ancestors, subgroups' with
            # include_descendants.
            g.get("/iterations", GL_ITERATION_QUERY),

            # Issues and MRs of the group's projects and its subgroups'
            # (GitLab hard-codes include_subgroups; projects shared into the
            # group are not included). The MR list holds MRs whose target is
            # in the subtree, fork MRs included (source_project_id and branch
            # only). Same filters and entity caveats as the project lists;
            # non_archived only narrows. The keyset cursor is project-only.
            g.get("/issues", GL_Q_ISSUE_FILTERS, {"non_archived": GL_BOOL}, GL_Q_PAGE),
            g.get("/issues_statistics", GL_Q_ISSUE_COUNT_FILTERS,
                  {"non_archived": GL_BOOL}),
            g.get("/merge_requests", GL_Q_MR_FILTERS, {"non_archived": GL_BOOL},
                  GL_Q_PAGE),
            # The group's own milestones (include_ancestors as on the project
            # list); one of them, and its issues and MRs (GitLab lists only
            # the group's direct projects').
            g.get("/milestones", GL_Q_MILESTONE_LIST, GL_Q_UPDATED, GL_Q_PAGE),
            g.get(f"/milestones/{GL_ID}"),
            g.get(f"/milestones/{GL_ID}/(?:issues|merge_requests)", GL_Q_PAGE),
            # Labels: with_counts stays out (an ancestor label's counts cover
            # the ancestor group's projects).
            g.get("/labels", GL_Q_GROUP_LABEL_SCOPE,
                  {"archived": GL_BOOL, "search": GL_FILTER_TEXT}, GL_Q_PAGE),
            g.get(f"/labels/{GL_LABEL_SEG}", GL_Q_GROUP_LABEL_SCOPE),
            g.get("/(?:subgroups|descendant_groups)", GL_Q_SUBGROUPS, GL_Q_PAGE),
            # Members, as on projects (members/all adds those of parent and
            # invited groups, as users); the same parameters stay out.
            g.get("/members", {"user_ids[]": GL_ID}, GL_Q_PAGE),
            g.get("/members/all", {"user_ids[]": GL_ID, "state": "awaiting|active"},
                  GL_Q_PAGE),
            g.get(f"/members/(?:all/)?{GL_ID}"),
            # The group's own boards and their lists.
            g.get("/boards", GL_Q_PAGE),
            g.get(f"/boards/{GL_ID}"),
            g.get(f"/boards/{GL_ID}/lists", GL_Q_PAGE),
            g.get(f"/boards/{GL_ID}/lists/{GL_ID}"),
            # Releases of the subtree's projects (simple: the short entity).
            g.get("/releases", {"simple": GL_BOOL}, GL_Q_SORT, GL_Q_PAGE),
            # The group wiki, raw only, as on projects.
            g.get("/wikis", {"with_content": GL_BOOL}),
            g.get(f"/wikis/{GL_NONEMPTY_PATH}", {"version": r"[0-9a-f]{7,64}"}),
            # Work items of the group (and, with include_descendants, of its
            # subgroups and projects), as on projects.
            *g.work_item_reads(GL_Q_WI_GROUP),
        ]

    request_headers = {"private-token"}
    if flags.get("write"):
        request_headers.add("content-type")
        wi = f"/-/work_items/{GL_IID}"
        rules += [
            p.write("/issues", "POST"),
            p.write(issue, "PUT"),
            # MR create. From a fork GitLab targets the upstream project
            # unless the fork sets mr_default_target_self, and the body's
            # target_project_id isn't checked (see the docs).
            p.write("/merge_requests", "POST"),
            p.write(mr, "PUT"),
            # glab issue/mr subscribe/unsubscribe, --time-estimate/
            # --time-spent and to-dos; the reset, subscribe and to-do calls
            # carry no body.
            p.write(f"(?:{issue}|{mr})/(?:subscribe|unsubscribe)", "POST", body=False),
            p.write(f"(?:{issue}|{mr})/(?:time_estimate|add_spent_time)", "POST"),
            p.write(f"(?:{issue}|{mr})/(?:reset_time_estimate|reset_spent_time)",
                    "POST", body=False),
            p.write(f"(?:{issue}|{mr})/todo", "POST", body=False),
            # Comments: notes, discussions (resolve included) and award
            # emoji on issues and MRs, commit discussions and comments (hex
            # SHAs only, as for the reads), and work item comments. A
            # comment body can carry quick actions (/merge, /approve,
            # /move, ...), which GitLab runs; the body isn't inspected
            # (user decision, see the docs' residual risks).
            *p.noteable_writes(issue, award_emoji=True),
            *p.noteable_writes(mr, award_emoji=True),
            *p.noteable_writes(commit, notes=False, resolve=False),
            p.write(f"{commit}/comments", "POST"),
            *p.noteable_writes(wi),
            # MR review: draft notes, publishing one or all of them.
            # bulk_publish's reviewer_state can set requested_changes (blocks
            # merging) or reviewed (clears the caller's own earlier request).
            p.write(f"{mr}/draft_notes", "POST"),
            p.write(f"{mr}/draft_notes/{GL_ID}", "PUT"),
            p.write(f"{mr}/draft_notes/{GL_ID}/publish", "PUT", body=False),
            p.write(f"{mr}/draft_notes/bulk_publish", "POST"),
            # glab ci lint / ci config compile: validation only, but the
            # body carries the whole CI config, so it's gated with the writes.
            p.write("/ci/lint", "POST"),
            # File uploads (glab issue --attach) for an issue, MR or
            # comment to link: nothing an issue or comment body couldn't
            # carry, only binary and larger (user decision, see the docs).
            # Listing and reading uploads (GET) stays denied.
            registries._r(p.prefix + "/uploads", methods=["POST"],
                          allow_percent=True, **_UPLOAD_BODY),
        ]
        if group_id is not None:
            # Comments on the scoped groups' work items, as on projects.
            rules += _GLScope(f"/api/v4/groups/{group_id}").noteable_writes(wi)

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
