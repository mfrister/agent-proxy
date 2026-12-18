"""
Tests for service presets (services.py) and their expansion into config
primitives (the `services` section of Config.from_data).

Run with:  pytest test_services.py -v
"""

import re

import pytest

import registries
import services
from config import Config, Credential


# ── Preset catalog ─────────────────────────────────────────────────────────────

class TestCatalog:
    def test_wraps_all_registry_presets(self):
        for name, hosts in registries.PRESETS.items():
            preset = services.SERVICE_PRESETS[name]
            assert preset.hosts == hosts
            assert preset.credential is None
            assert preset.host_param is None

    def test_github_preset(self):
        preset = services.SERVICE_PRESETS["github"]
        # No static `hosts` entry: api.github.com is only reachable through
        # scope_template (scoped) or the explicit `unrestricted: true` opt-out.
        assert preset.hosts == {}
        assert preset.credential.header == "Authorization"
        assert preset.credential.on_host == "api.github.com"
        assert preset.credential.wrap("ghp_x") == "token ghp_x"

    def test_gitlab_preset(self):
        preset = services.SERVICE_PRESETS["gitlab"]
        assert preset.host_param is not None
        assert preset.host_param.name == "host"
        assert preset.host_param.required is True
        assert preset.hosts == {}
        assert preset.credential.header == "PRIVATE-TOKEN"
        assert preset.credential.on_host is None
        assert preset.credential.wrap("glpat-x") == "glpat-x"

    def test_fake_prefixes_fit_fake_length(self):
        for name, preset in services.SERVICE_PRESETS.items():
            cred = preset.credential
            if cred is not None:
                assert len(cred.fake_prefix) < cred.fake_length, name
                assert "{token}" in cred.value_template, name


# ── Expansion via Config.from_data ─────────────────────────────────────────────

class TestExpansion:
    def test_github_credential_and_allowlist(self):
        # Credential wiring, exercised via the explicit unrestricted opt-out
        # -- the scoped path (the actual security property) has its own
        # TestScopedServiceExpansion tests below.
        cfg = Config.from_data({"services": [
            {"service": "github", "fake_value": "ghp_fake", "real_value": "ghp_real",
             "unrestricted": True},
        ]})
        assert cfg.credentials == [Credential(
            host="api.github.com", header="Authorization",
            fake_value="token ghp_fake", real_value="token ghp_real",
            preset="github",
        )]
        assert "api.github.com" in cfg.hosts
        assert cfg.hosts["api.github.com"][0].rules is None

    def test_gitlab_with_host(self):
        cfg = Config.from_data({"services": [
            {"service": "gitlab", "host": "gitlab.example.com",
             "fake_value": "glpat-fake", "real_value": "glpat-real",
             "unrestricted": True},
        ]})
        assert cfg.credentials == [Credential(
            host="gitlab.example.com", header="PRIVATE-TOKEN",
            fake_value="glpat-fake", real_value="glpat-real",
            preset="gitlab",
        )]
        assert "gitlab.example.com" in cfg.hosts
        assert cfg.hosts["gitlab.example.com"][0].rules is None

    def test_registry_service_bare_string(self):
        cfg = Config.from_data({"services": ["npm"]})
        assert cfg.hosts["registry.npmjs.org"][0].rules.source == "npm"
        assert cfg.credentials == []
        assert all(e.rules is not None for entries in cfg.hosts.values() for e in entries)
        assert cfg.hosts["registry.npmjs.org"][0].host_config.allow_response_cookies == []

    def test_credential_attached_to_its_hosts_entry(self):
        cfg = Config.from_data({"services": [
            {"service": "github", "fake_value": "ghp_fake",
             "real_value": "ghp_real", "unrestricted": True},
        ]})
        [entry] = cfg.hosts["api.github.com"]
        assert entry.credential is cfg.credentials[0]

    def test_gitlab_without_host_raises(self):
        with pytest.raises(ValueError, match="requires a 'host'"):
            Config.from_data({"services": [
                {"service": "gitlab", "fake_value": "f", "real_value": "r"},
            ]})

    def test_host_on_fixed_host_service_raises(self):
        with pytest.raises(ValueError, match="does not take a 'host'"):
            Config.from_data({"services": [
                {"service": "github", "host": "evil.example.com",
                 "fake_value": "f", "real_value": "r"},
            ]})

    def test_unknown_service_raises(self):
        with pytest.raises(ValueError, match="nonexistent"):
            Config.from_data({"services": ["nonexistent"]})

    def test_missing_token_raises(self):
        with pytest.raises(ValueError, match="real_value"):
            Config.from_data({"services": [
                {"service": "github", "fake_value": "ghp_fake"},
            ]})
        with pytest.raises(ValueError, match="fake_value"):
            Config.from_data({"services": [
                {"service": "github", "real_value": "ghp_real"},
            ]})

    def test_token_on_registry_service_raises(self):
        with pytest.raises(ValueError, match="takes no credential"):
            Config.from_data({"services": [
                {"service": "npm", "real_value": "secret"},
            ]})

    def test_entry_without_service_key_raises(self):
        with pytest.raises(ValueError, match="services\\[0\\]"):
            Config.from_data({"services": [{"host": "example.com"}]})

    def test_secret_reference_expanded_through_template(self, tmp_path):
        secrets = tmp_path / "secrets.yaml"
        secrets.write_text("GITHUB_TOKEN: ghp_real\n")
        cfg = Config.from_data({
            "secrets_file": str(secrets),
            "services": [
                {"service": "github", "fake_value": "ghp_fake",
                 "real_value": "${GITHUB_TOKEN}", "unrestricted": True},
            ],
        })
        assert cfg.credentials[0].real_value == "token ghp_real"

    def test_credential_header_wired_into_restricted_rules(self):
        # A hypothetical combined preset: credential on a restricted host must
        # have its header added to that host's request_headers, or scrubbing
        # would strip it before the broker runs.
        combined = services.ServicePreset(
            hosts=dict(registries.PRESETS["npm"]),
            credential=services.CredentialSpec(
                header="Authorization", value_template="Bearer {token}",
                on_host="registry.npmjs.org",
            ),
        )
        with pytest.MonkeyPatch.context() as mp:
            mp.setitem(services.SERVICE_PRESETS, "npm-auth", combined)
            cfg = Config.from_data({"services": [
                {"service": "npm-auth", "fake_value": "f", "real_value": "r"},
            ]})
        rules = cfg.hosts["registry.npmjs.org"][0].rules
        assert "authorization" in rules.request_headers
        # The catalog's own npm preset is untouched (frozen dataclass replaced,
        # not mutated).
        assert "authorization" not in registries.PRESETS["npm"]["registry.npmjs.org"].request_headers


# ── ServicePreset.build_scope ───────────────────────────────────────────────────

class TestBuildScope:
    def test_unknown_param_rejected(self):
        preset = services.SERVICE_PRESETS["github"]
        with pytest.raises(ValueError, match="unknown scope param"):
            preset.build_scope({"bogus": ["x"]})

    def test_empty_list_rejected(self):
        preset = services.SERVICE_PRESETS["github"]
        with pytest.raises(ValueError, match="non-empty list"):
            preset.build_scope({"repos": []})

    def test_scalar_for_list_param_rejected(self):
        preset = services.SERVICE_PRESETS["github"]
        with pytest.raises(ValueError, match="non-empty list"):
            preset.build_scope({"repos": "myorg/myrepo"})

    def test_list_for_scalar_param_rejected(self):
        # github/gitlab's own scope_params are all list=True; exercise the
        # scalar branch directly with a synthetic single-value param.
        preset = services.ServicePreset(
            name="synthetic",
            scope_params=(services.ScopeParam("region", r"[a-z]{2,8}", list=False),),
        )
        with pytest.raises(ValueError, match="single value"):
            preset.build_scope({"region": ["us-east"]})

    def test_non_string_value_rejected(self):
        preset = services.SERVICE_PRESETS["github"]
        with pytest.raises(ValueError, match="must be a string"):
            preset.build_scope({"repos": [123]})

    def test_malformed_value_rejected(self):
        preset = services.SERVICE_PRESETS["github"]
        with pytest.raises(ValueError, match="does not match"):
            preset.build_scope({"repos": ["not a valid repo!!"]})

    def test_no_scope_at_all_rejected(self):
        preset = services.SERVICE_PRESETS["github"]
        with pytest.raises(ValueError, match="at least one scope param"):
            preset.build_scope({})

    def test_case_variant_repo_still_matches(self):
        # GitHub/GitLab resolve owner/repo case-insensitively.
        preset = services.SERVICE_PRESETS["github"]
        escaped = preset.build_scope({"repos": ["MyOrg/MyRepo"]})
        spec = preset.scope_template(escaped, {}, None)
        rules = registries.compile_host_rules(spec["api.github.com"], source="github")
        result = registries.evaluate(
            rules, method="GET", path_with_query="/repos/myorg/myrepo",
            headers={}, body_len=0,
        )
        assert isinstance(result, registries.Allowed)

    def test_error_names_service_and_param(self):
        preset = services.SERVICE_PRESETS["github"]
        with pytest.raises(ValueError, match=r"github.*repos"):
            preset.build_scope({"repos": ["nope!!"]})

    def test_gitlab_unknown_param_rejected(self):
        preset = services.SERVICE_PRESETS["gitlab"]
        with pytest.raises(ValueError, match="unknown scope param"):
            preset.build_scope({"projects": ["team/backend"], "extra": ["x"]})


# ── Scoped GitHub rules: the actual security property ──────────────────────────
#
# These compile the generated spec with registries.compile_host_rules and
# drive it through registries.evaluate, so the real rule engine is under
# test, not just the template string.

def _github_eval(scope, flags, method, path, body_len=0, content_type=None):
    preset = services.SERVICE_PRESETS["github"]
    escaped = preset.build_scope(scope)
    spec = preset.scope_template(escaped, flags, None)
    rules = registries.compile_host_rules(spec["api.github.com"], source="github")
    return registries.evaluate(
        rules, method=method, path_with_query=path, headers={},
        body_len=body_len, content_type=content_type,
    )


class TestScopedGitHubRules:
    def test_regex_metacharacters_matched_literally(self):
        # '+' isn't a legal GitHub repo-name character, so build_scope's own
        # pattern would reject it before this ever reaches literal_alternation
        # -- bypass that gate here (as literal_alternation(items) directly) to
        # prove the *template + compiled rule set*, not just build_scope's
        # allowlist, treats operator input literally rather than as regex.
        preset = services.SERVICE_PRESETS["github"]
        for repo in ("myorg/a.b", "myorg/a+b"):
            escaped = {"repos": registries.literal_alternation([repo])}
            spec = preset.scope_template(escaped, {}, None)
            rules = registries.compile_host_rules(spec["api.github.com"], source="github")
            result = registries.evaluate(
                rules, method="GET", path_with_query="/repos/myorg/axb",
                headers={}, body_len=0,
            )
            assert isinstance(result, registries.Violation), repo

    def test_in_scope_repo_allowed_out_of_scope_denied(self):
        scope = {"repos": ["myorg/myrepo"]}
        allowed = _github_eval(scope, {}, "GET", "/repos/myorg/myrepo")
        denied = _github_eval(scope, {}, "GET", "/repos/otherorg/otherrepo")
        assert isinstance(allowed, registries.Allowed)
        assert isinstance(denied, registries.Violation)

    def test_org_scope_is_boundary_anchored(self):
        scope = {"orgs": ["myorg"]}
        allowed = _github_eval(scope, {}, "GET", "/repos/myorg/anything")
        evil = _github_eval(scope, {}, "GET", "/repos/myorg-evil/repo")
        assert isinstance(allowed, registries.Allowed)
        assert isinstance(evil, registries.Violation)

    def test_traversal_denied(self):
        scope = {"repos": ["myorg/myrepo"]}
        result = _github_eval(
            scope, {}, "GET", "/repos/myorg/myrepo/../../otherorg/x"
        )
        assert isinstance(result, registries.Violation)

    def test_percent_encoded_traversal_denied(self):
        scope = {"repos": ["myorg/myrepo"]}
        result = _github_eval(
            scope, {}, "GET", "/repos/myorg/myrepo%2e%2e/x"
        )
        assert isinstance(result, registries.Violation)

    def test_write_gates_post_to_issues(self):
        scope = {"repos": ["myorg/myrepo"]}
        path = "/repos/myorg/myrepo/issues"
        without_write = _github_eval(scope, {}, "POST", path, body_len=10,
                                      content_type="application/json")
        with_write = _github_eval(scope, {"write": True}, "POST", path, body_len=10,
                                   content_type="application/json")
        assert isinstance(without_write, registries.Violation)
        assert isinstance(with_write, registries.Allowed)

    def test_write_still_bounds_body_size_and_content_type(self):
        scope = {"repos": ["myorg/myrepo"]}
        path = "/repos/myorg/myrepo/issues"
        oversized = _github_eval(scope, {"write": True}, "POST", path,
                                  body_len=100_000, content_type="application/json")
        wrong_type = _github_eval(scope, {"write": True}, "POST", path,
                                   body_len=10, content_type="text/plain")
        assert isinstance(oversized, registries.Violation)
        assert isinstance(wrong_type, registries.Violation)

    def test_graphql_gated_by_flag(self):
        scope = {"repos": ["myorg/myrepo"]}
        path = "/graphql"
        without = _github_eval(scope, {}, "POST", path, body_len=10,
                                content_type="application/json")
        with_flag = _github_eval(scope, {"graphql": True}, "POST", path, body_len=10,
                                  content_type="application/json")
        assert isinstance(without, registries.Violation)
        assert isinstance(with_flag, registries.Allowed)

    def test_authorization_survives_header_scrubbing(self):
        preset = services.SERVICE_PRESETS["github"]
        escaped = preset.build_scope({"repos": ["myorg/myrepo"]})
        rules_no_write = registries.compile_host_rules(
            preset.scope_template(escaped, {}, None)["api.github.com"], source="github"
        )
        rules_write = registries.compile_host_rules(
            preset.scope_template(escaped, {"write": True}, None)["api.github.com"],
            source="github",
        )
        assert "authorization" in rules_no_write.request_headers
        assert "authorization" in rules_write.request_headers
        assert "content-type" in rules_write.request_headers
        assert "content-type" not in rules_no_write.request_headers


# ── Scoped GitLab rules ──────────────────────────────────────────────────────────

def _gitlab_eval(scope, flags, method, path, body_len=0, content_type=None,
                  host="gitlab.example.com"):
    preset = services.SERVICE_PRESETS["gitlab"]
    escaped = preset.build_scope(scope)
    spec = preset.scope_template(escaped, flags, host)
    rules = registries.compile_host_rules(spec[host], source="gitlab")
    return registries.evaluate(
        rules, method=method, path_with_query=path, headers={},
        body_len=body_len, content_type=content_type,
    )


# Must-allow and must-deny tables for the scoped gitlab preset, one block
# per API area. Each entry is (method, path); a path starting with "/api/"
# is used as is, any other path is relative to the in-scope project
# _GL_PROJECT. _GL_TABLE_SCOPE also scopes the group team/sandbox, for
# group-level entries. Allowed reads are checked without flags, allowed
# writes with write: true; denials are always checked with write: true, so
# no write rule can open them either.
_GL_PROJECT = "/api/v4/projects/team%2Fbackend"
_GL_TABLE_SCOPE = {"projects": ["team/backend"], "groups": ["team/sandbox"]}
_GL_SHA = "0123abcd"
_GL_FULL_SHA = "0123456789abcdef0123456789abcdef01234567"
_GL_GROUP = "/api/v4/groups/team%2Fsandbox"

GITLAB_MUST_ALLOW = [
    # ── Repository and commits ──
    ("GET", "/repository/files/lib%2Fapp.rb/raw?lfs=true&ref=main"),
    ("HEAD", "/repository/files/README.md/raw"),
    ("GET", "/repository/files/lib%2Fapp.rb/blame?range%5Bend%5D=20&range%5Bstart%5D=1"
            "&ref=feature%2Fx"),
    ("GET", f"/repository/blobs/{_GL_SHA}/raw"),
    ("GET", f"/repository/commits/{_GL_SHA}?stats=false"),
    ("GET", f"/repository/commits/{_GL_SHA}/diff?page=1&per_page=20&unidiff=true"),
    ("GET", f"/repository/commits/{_GL_SHA}/refs?per_page=50&type=branch"),
    ("GET", f"/repository/commits/{_GL_SHA}/comments?page=2"),
    ("GET", f"/repository/commits/{_GL_SHA}/sequence?first_parent=true"),
    ("GET", f"/repository/commits/{_GL_SHA}/signature"),
    ("GET", f"/repository/commits/{_GL_SHA}/merge_requests?per_page=20&state=merged"),
    ("GET", f"/repository/commits/{_GL_SHA}/statuses?all=true&name=rspec+unit"
            "&order_by=pipeline_id&pipeline_id=123&ref=main&sort=desc&stage=test"),
    ("GET", f"/repository/commits/{_GL_SHA}/discussions?per_page=20"),
    ("GET", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA}"),
    ("GET", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA}/notes"),
    ("GET", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA}/notes/9"),
    ("GET", "/repository/changed_paths?find_renames=true&from=main&per_page=100"
            "&to=feature%2Fx"),
    ("GET", "/repository/diff_stats?from=v1.0&to=v1.1"),
    ("GET", "/repository/diverging_commits?from=main&max_count=1000&to=feature%2Fx"),
    ("GET", "/repository/merge_base?refs%5B%5D=main&refs%5B%5D=feature%2Fx"),
    ("GET", "/repository/branches?page_token=feature%2Fx&per_page=20&search=%5Efeature"
            "&sort=updated_desc"),
    ("GET", "/repository/tags?order_by=version&page_token=v1.2.0&per_page=20"
            "&search=%5Ev1.&sort=desc"),
    ("GET", "/repository/tags/v1.2.0"),
    ("GET", "/repository/tags/release%2F1.0"),
    ("GET", "/repository/tags/v1.2.0/signature"),
    ("GET", "/repository/contributors?order_by=commits&ref=main&sort=desc"),
    ("GET", "/repository/changelog?config_file=.gitlab%2Fchangelog_config.yml"
            f"&config_file_ref=main&date=2026-10-01T00%3A00%3A00Z&from={_GL_SHA}"
            "&to=main&trailer=Changelog&version=1.2.0"),
    ("GET", "/repository/changelog.txt?date=2026-10-01&version=1.2.0-rc.1%2Bbuild.5"),
    ("GET", "/repository/archive?path=docs&sha=main"),
    ("GET", "/repository/archive?format=zip&sha=v1.2.0"),
    ("GET", "/repository/archive.tar.gz?sha=feature%2Fx"),
    ("HEAD", "/repository/archive.zip"),
    ("GET", f"/repository/tree?page_token={_GL_FULL_SHA}&pagination=keyset&per_page=100"
            "&recursive=true&ref=main"),
    ("GET", "/protected_branches?per_page=20&search=release"),
    ("GET", "/protected_branches/main"),
    ("GET", "/protected_branches/release-*"),
    ("GET", "/protected_branches/release%2F*"),
    ("GET", "/protected_tags?per_page=20"),
    ("GET", "/protected_tags/v*"),

    # ── Issues and merge requests ──
    ("GET", "/issues?iids%5B%5D=7&iids%5B%5D=9&not%5Biids%5D%5B%5D=8"),
    ("GET", "/issues?milestone_id=Upcoming&not%5Bmilestone%5D=Release+1.0"),
    ("GET", "/issues?not%5Bmilestone_id%5D=None&health_status=at_risk&weight=3"
            "&not%5Bweight%5D=5"),
    ("GET", "/issues?epic_id=12&iteration_title=Sprint+4&due_date=overdue"),
    ("GET", "/issues?epic_id=None&not%5Biteration_id%5D=42"
            "&not%5Biteration_title%5D=Sprint+3&weight=Any"),
    ("GET", "/issues?my_reaction_emoji=thumbsup&with_labels_details=true"),
    ("GET", "/issues?my_reaction_emoji=%2B1"),
    ("GET", "/issues?due_date=next_month_and_previous_two_weeks&order_by=created_at"
            "&pagination=keyset&per_page=20&sort=desc"),
    ("GET", "/issues?cursor=eyJpZCI6IjEyMyIsIl9rZCI6Im4ifQ%3D%3D&order_by=created_at"
            "&pagination=keyset&per_page=20&sort=desc"),
    ("GET", "/issues_statistics"),
    ("GET", "/issues_statistics?assignee_id=17&labels=bug&milestone_id=Started"
            "&search=login&in=title"),
    ("GET", "/issues/7/notes?activity_filter=only_comments&order_by=updated_at&per_page=20"),
    ("GET", "/issues/7/notes/9"),
    ("GET", "/issues/7/discussions?page=2&per_page=20"),
    ("GET", f"/issues/7/discussions/{_GL_FULL_SHA}"),
    ("GET", f"/issues/7/discussions/{_GL_FULL_SHA}/notes"),
    ("GET", f"/issues/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("GET", "/issues/7/award_emoji?per_page=20"),
    ("GET", "/issues/7/award_emoji/123"),
    ("GET", "/issues/7/notes/9/award_emoji"),
    ("HEAD", "/issues/7/notes/9/award_emoji/123"),
    ("GET", "/issues/7/resource_label_events?page=1&per_page=50"),
    ("GET", "/issues/7/resource_state_events/123"),
    ("GET", "/issues/7/resource_milestone_events"),
    ("GET", "/issues/7/resource_iteration_events/123"),
    ("GET", "/issues/7/resource_weight_events?per_page=20"),
    ("GET", "/issues/7/participants?per_page=50"),
    ("GET", "/issues/7/time_stats"),
    ("GET", "/issues/7/closed_by?page=1"),
    ("GET", "/merge_requests?draft=true&in=title&iids%5B%5D=7&view=simple"),
    ("GET", "/merge_requests?merged_after=2026-10-01T00%3A00%3A00Z"
            "&merged_before=2026-11-01T00%3A00%3A00Z&updated_after=2026-10-01T00%3A00%3A00Z"
            "&updated_before=2026-11-01T00%3A00%3A00Z"),
    ("GET", "/merge_requests?source_project_id=123&with_labels_details=true"),
    ("GET", "/merge_requests?not%5Bauthor_id%5D=17&not%5Bassignee_id%5D=17"
            "&not%5Breviewer_id%5D=17&not%5Bmilestone%5D=Release+1.0"),
    ("GET", "/merge_requests/7/notes?activity_filter=only_activity&sort=asc"),
    ("GET", "/merge_requests/7/notes/9"),
    ("GET", "/merge_requests/7/discussions?page=1&per_page=30&sort=asc"),
    ("GET", f"/merge_requests/7/discussions/{_GL_FULL_SHA}"),
    ("GET", f"/merge_requests/7/discussions/{_GL_FULL_SHA}/notes"),
    ("GET", f"/merge_requests/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("GET", "/merge_requests/7/award_emoji"),
    ("GET", "/merge_requests/7/award_emoji/123"),
    ("GET", "/merge_requests/7/notes/9/award_emoji?per_page=20"),
    ("GET", "/merge_requests/7/notes/9/award_emoji/123"),
    ("GET", "/merge_requests/7/resource_label_events"),
    ("GET", "/merge_requests/7/resource_milestone_events/123"),
    ("GET", "/merge_requests/7/resource_state_events?per_page=100"),
    ("GET", "/merge_requests/7/participants?page=2"),
    ("GET", "/merge_requests/7/reviewers"),
    ("GET", "/merge_requests/7/time_stats"),
    ("GET", "/merge_requests/7/approvals"),
    ("GET", "/merge_requests/7/draft_notes"),
    ("GET", "/merge_requests/7/draft_notes/9"),
    ("GET", "/merge_requests/7/context_commits?per_page=20"),
    ("GET", "/merge_requests/7/changes?unidiff=true"),

    # ── CI ──
    ("GET", "/jobs?page=1&per_page=100&ref=feature%2Fx&scope%5B%5D=failed"
            "&scope%5B%5D=waiting_for_callback"),
    ("GET", "/jobs?scope=success"),
    ("GET", "/jobs/456/trace?byte_limit=65536&byte_offset=0"),
    ("GET", "/jobs/456/artifacts"),
    ("GET", "/jobs/456/artifacts?file_type=archive"),
    ("GET", "/jobs/456/artifacts?file_type=junit"),
    ("HEAD", "/jobs/456/artifacts?file_type=cobertura"),
    ("GET", "/jobs/456/artifacts/tree?page=1&path=coverage%2Fhtml&per_page=100"
            "&recursive=true"),
    ("GET", "/jobs/456/artifacts/tree"),
    ("GET", "/jobs/456/artifacts/coverage/index.html"),
    ("GET", "/jobs/456/artifacts/coverage%2Findex.html"),
    ("GET", "/jobs/artifacts/main/raw/dist/app.tar.gz?job=build"),
    ("GET", "/jobs/artifacts/feature/x/raw/report.json?job=build+linux"
            "&search_recent_successful_pipelines=true"),
    ("GET", "/pipelines/123/trigger_jobs?page=1&per_page=100"),
    ("GET", "/pipelines/123/test_report"),
    ("GET", "/pipelines/123/test_report_summary"),
    ("GET", "/environments?per_page=20&states=available"),
    ("GET", "/environments?name=review%2Ffeature-x"),
    ("GET", "/environments?search=prod"),
    ("GET", "/environments/9"),
    ("GET", "/deployments?environment=production&order_by=finished_at&sort=desc"
            "&status=success&updated_after=2026-10-01T00%3A00%3A00Z"),
    ("GET", "/deployments?finished_after=2026-10-01T00%3A00%3A00Z"
            "&finished_before=2026-11-01T00%3A00%3A00Z&per_page=50"),
    ("GET", "/deployments/9"),

    # ── Project ──
    ("GET", "/milestones?iids%5B%5D=3&state=all"),
    ("GET", "/milestones?search=release&sort=due_date_asc&updated_after="
            "2026-10-01T00%3A00%3A00Z"),
    ("GET", "/milestones?containing_date=2026-10-15&end_date=2026-12-31"
            "&search_title=Sprint&start_date=2026-10-01T00%3A00%3A00Z"),
    ("GET", "/milestones/3"),
    ("GET", "/milestones/3/issues?per_page=100"),
    ("GET", "/milestones/3/merge_requests?page=2"),
    ("GET", "/labels/12"),
    ("GET", "/labels/bug?include_ancestor_groups=false"),
    ("GET", "/labels/needs%20review"),
    ("GET", "/labels/priority::high"),
    ("GET", "/labels/priority%3A%3Ahigh"),
    ("GET", "/labels/area%2Fapi"),
    ("GET", "/members?per_page=100&user_ids%5B%5D=17"),
    ("GET", "/members/all?page=2&state=active&user_ids%5B%5D=17&user_ids%5B%5D=19"),
    ("GET", "/members/17"),
    ("GET", "/members/all/17"),
    ("GET", "/users?per_page=20&search=jane"),
    ("GET", "/boards?per_page=20"),
    ("GET", "/boards/3"),
    ("GET", "/boards/3/lists?page=1"),
    ("GET", "/boards/3/lists/9"),
    ("GET", "/events?action=pushed&after=2026-10-01&before=2026-11-01&sort=desc"
            "&target_type=merge_request&per_page=50"),
    ("GET", "/releases?order_by=released_at&sort=desc&updated_after="
            "2026-10-01T00%3A00%3A00Z&per_page=20"),
    ("GET", "/releases/v1.2.0"),
    ("GET", "/releases/release%2F1.0"),
    ("GET", "/releases/v1.2.0/assets/links?per_page=20"),
    ("GET", "/releases/v1.2.0/assets/links/9"),
    ("GET", "/wikis?with_content=true"),
    ("GET", "/wikis/home"),
    ("GET", "/wikis/dev/setup-guide?version=0123abcd"),
    ("GET", "/wikis/dev%2Fsetup-guide"),
    ("GET", "/snippets?page=1"),
    ("GET", "/snippets/9"),
    ("GET", "/snippets/9/raw"),
    ("GET", "/snippets/9/files/main/config.yml/raw"),
    ("GET", "/snippets/9/files/main/dir%2Fconfig.yml/raw"),
    ("GET", "/snippets/9/notes?order_by=created_at&sort=asc"),
    ("GET", "/snippets/9/notes/9"),
    ("GET", "/snippets/9/discussions?per_page=20"),
    ("GET", f"/snippets/9/discussions/{_GL_FULL_SHA}/notes/9"),
    ("GET", "/snippets/9/award_emoji/123"),
    ("GET", "/snippets/9/notes/9/award_emoji"),
    ("GET", "/search?scope=issues&search=login+timeout&state=opened"),
    ("GET", "/-/search?scope=blobs&search=def+initialize%28&ref=main"
            "&num_context_lines=3"),
    ("GET", "/search?scope=merge_requests&search=fix&source_branch=feature%2Fx"
            "&not%5Btarget_branch%5D=main&author_username=jane.doe"
            "&label_name%5B%5D=bug&fields%5B%5D=title&confidential=false"),
    ("GET", "/search?scope=commits&search=%22exact+phrase%22&page=2&per_page=20"),
    ("GET", "/search?scope=users&search=jane"),
    ("GET", "/statistics"),

    # ── Work items ──
    ("GET", "/-/work_items"),
    ("HEAD", "/-/work_items"),
    ("GET", "/-/work_items?state=opened&order_by=updated_at&sort=desc&per_page=50"
            "&features=description,assignees,labels,milestone,iteration,status"
            "&fields=id,iid,title,state,web_url,author,namespace,reference"),
    ("GET", "/-/work_items?cursor=eyJpZCI6IjE0In0%3D&per_page=20&pagination=keyset"),
    ("GET", "/-/work_items?features=" + ",".join(services.GL_WI_FEATURES)),
    ("GET", "/-/work_items?fields=" + ",".join(services.GL_WI_FIELDS)),
    # every occurrence of a repeated key is checked; safe values pass
    ("GET", "/-/work_items?features=labels&features=weight"),
    # a percent-encoding of a safe name decodes to that name
    ("GET", "/-/work_items?features=%6Cabels%2Cweight"),
    ("GET", "/-/work_items?search=login+timeout&in=title%2Cdescription"
            "&label_name=bug,priority%3A%3Ahigh&milestone_title=v1.0"
            "&author_username=jane.doe&assignee_usernames=jane.doe,bob"
            "&my_reaction_emoji=thumbsup&confidential=false"),
    ("GET", "/-/work_items?ids=12,13&iids=7,9&work_item_type_names=Issue,Task"
            "&created_after=2026-01-01T00:00:00Z&due_before=2026-12-31"
            "&timeframe%5Bstart%5D=2026-01-01&timeframe%5Bend%5D=2026-03-31"
            "&subscribed=EXPLICITLY_SUBSCRIBED&parent_wildcard_id=None"
            "&release_tag=v1.2.0&crm_contact_id=3"),
    ("GET", "/-/work_items?not%5Blabel_name%5D=wontfix&not%5Bauthor_username%5D=bob"
            "&not%5Bmilestone_wildcard_id%5D=Started&or%5Blabel_names%5D=bug,docs"
            "&or%5Bassignee_usernames%5D=jane.doe&not%5Bparent_ids%5D=12"),
    ("GET", "/-/work_items?iteration_wildcard_id=Current&health_status_filter=at_risk"
            "&weight=3&status%5Bname%5D=In+progress&not%5Bweight%5D=none"
            "&verification_status_widget%5Bverification_status%5D=passed"
            "&not%5Bhealth_status_filter%5D=on_track,at_risk&iteration_cadence_id=4"),
    ("GET", "/-/work_items?custom_field%5B%5D%5Bcustom_field_id%5D=3"
            "&custom_field%5B%5D%5Bselected_option_ids%5D=1,2"),
    ("GET", "/-/work_items/7"),
    ("GET", "/-/work_items/7?features=description,time_tracking,agent_plan,custom_fields"
            "&fields=title_html,closed_by,has_children"),
    ("GET", "/-/work_items/7/notes?order_by=updated_at&sort=asc"
            "&activity_filter=only_comments&cursor=eyJpZCI6IjE0In0&per_page=100"),
    ("GET", "/-/work_items/7/notes/9"),
    ("GET", "/-/work_items/7/discussions?sort=desc&activity_filter=all_notes&per_page=20"),
    ("GET", f"/-/work_items/7/discussions/{_GL_FULL_SHA}"),
    ("GET", f"/-/work_items/7/discussions/{_GL_FULL_SHA}/notes?cursor=eyJpZCI6IjE0In0"),
    ("GET", f"/-/work_items/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("GET", "/-/work_items/7/award_emoji?per_page=20"),
    ("GET", "/-/work_items/7/related_branches"),
    ("GET", "/-/work_items/7/linked_resources?per_page=20"),
    ("GET", "/api/v4/projects/team%2Fsandbox%2Fapp/-/work_items/7/notes"),

    # ── Groups (scope.groups) ──
    ("GET", f"{_GL_GROUP}/issues?in=title%2Cdescription&order_by=created_at"
            "&per_page=30&sort=desc&state=opened"),
    ("GET", f"{_GL_GROUP}%2Fsub/issues?labels=bug&non_archived=true&assignee_id=Any"
            "&not%5Blabels%5D=wontfix&with_labels_details=true&page=2"),
    ("HEAD", f"{_GL_GROUP}/issues"),
    ("GET", f"{_GL_GROUP}/issues_statistics?confidential=false&milestone=v1.0"
            "&non_archived=true"),
    ("GET", f"{_GL_GROUP}/merge_requests?state=opened&per_page=30&draft=false"
            "&source_project_id=9&non_archived=false&view=simple"),
    ("GET", f"{_GL_GROUP}/milestones?state=active&include_ancestors=true"
            "&search=Sprint&sort=due_date_asc&per_page=100"),
    ("GET", f"{_GL_GROUP}/milestones?include_parent_milestones=true&title=v1.0"),
    ("GET", f"{_GL_GROUP}/milestones/3"),
    ("GET", f"{_GL_GROUP}/milestones/3/issues?per_page=100"),
    ("GET", f"{_GL_GROUP}/milestones/3/merge_requests?page=2"),
    ("GET", f"{_GL_GROUP}/labels?include_ancestor_groups=false"
            "&include_descendant_groups=true&only_group_labels=false&search=bug"
            "&archived=false&per_page=100"),
    ("GET", f"{_GL_GROUP}/labels/12"),
    ("GET", f"{_GL_GROUP}/labels/priority%3A%3Ahigh?include_ancestor_groups=false"),
    ("GET", f"{_GL_GROUP}/subgroups?order_by=name&sort=asc"
            "&min_access_level=30&search=api&skip_groups%5B%5D=12&per_page=100"),
    ("GET", f"{_GL_GROUP}/descendant_groups?archived=false&owned=true"
            "&visibility=private&marked_for_deletion_on=2026-10-01&page=2"),
    ("GET", f"{_GL_GROUP}/members?per_page=100&user_ids%5B%5D=17"),
    ("GET", f"{_GL_GROUP}/members/all?state=active&user_ids%5B%5D=17"),
    ("GET", f"{_GL_GROUP}/members/17"),
    ("GET", f"{_GL_GROUP}/members/all/17"),
    ("GET", f"{_GL_GROUP}/boards?per_page=20"),
    ("GET", f"{_GL_GROUP}/boards/3"),
    ("GET", f"{_GL_GROUP}/boards/3/lists?page=1"),
    ("GET", f"{_GL_GROUP}/boards/3/lists/9"),
    ("GET", f"{_GL_GROUP}/releases?simple=true&sort=desc&per_page=20"),
    ("GET", f"{_GL_GROUP}/wikis?with_content=false"),
    ("GET", f"{_GL_GROUP}/wikis/home"),
    ("GET", f"{_GL_GROUP}/wikis/dev%2Fsetup?version=0123abcd"),
    ("GET", f"{_GL_GROUP}%2Fsub%2Fdeeper/wikis/dev/setup"),
    ("GET", f"{_GL_GROUP}/-/work_items?include_descendants=true&include_archived=false"
            "&state=opened&features=labels&fields=id,title"),
    ("GET", f"{_GL_GROUP}%2Fsub/-/work_items/7?features=iteration"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/notes?activity_filter=only_comments"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/award_emoji"),

    # ── Writes (write: true) ──
    ("POST", "/issues"),
    ("PUT", "/issues/7"),
    ("POST", "/merge_requests"),
    ("PUT", "/merge_requests/7"),
    ("POST", "/issues/7/subscribe"),
    ("POST", "/merge_requests/7/subscribe"),
    ("POST", "/merge_requests/7/unsubscribe"),
    ("POST", "/merge_requests/7/time_estimate"),
    ("POST", "/merge_requests/7/add_spent_time"),
    ("POST", "/merge_requests/7/reset_time_estimate"),
    ("POST", "/merge_requests/7/reset_spent_time"),
    ("POST", "/issues/7/todo"),
    ("POST", "/merge_requests/7/todo"),
    # comments on issues and MRs
    ("POST", "/issues/7/notes"),
    ("PUT", "/issues/7/notes/9"),
    ("POST", "/issues/7/discussions"),
    ("POST", f"/issues/7/discussions/{_GL_FULL_SHA}/notes"),
    ("PUT", f"/issues/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("PUT", f"/issues/7/discussions/{_GL_FULL_SHA}"),
    ("POST", "/merge_requests/7/notes"),
    ("PUT", "/merge_requests/7/notes/9"),
    ("POST", "/merge_requests/7/discussions"),
    ("POST", f"/merge_requests/7/discussions/{_GL_FULL_SHA}/notes"),
    ("PUT", f"/merge_requests/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("PUT", f"/merge_requests/7/discussions/{_GL_FULL_SHA}"),
    ("POST", "/issues/7/award_emoji"),
    ("POST", "/issues/7/notes/9/award_emoji"),
    ("POST", "/merge_requests/7/award_emoji"),
    ("POST", "/merge_requests/7/notes/9/award_emoji"),
    # commit comments and discussions (hex SHA)
    ("POST", f"/repository/commits/{_GL_SHA}/comments"),
    ("POST", f"/repository/commits/{_GL_FULL_SHA}/comments"),
    ("POST", f"/repository/commits/{_GL_SHA}/discussions"),
    ("POST", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA}/notes"),
    ("PUT", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA}/notes/9"),
    # MR draft notes
    ("POST", "/merge_requests/7/draft_notes"),
    ("PUT", "/merge_requests/7/draft_notes/9"),
    ("PUT", "/merge_requests/7/draft_notes/9/publish"),
    ("POST", "/merge_requests/7/draft_notes/bulk_publish"),
    # file uploads (glab --attach), multipart only
    ("POST", "/uploads"),
    # work item comments, project and group
    ("POST", "/-/work_items/7/notes"),
    ("PUT", "/-/work_items/7/notes/9"),
    ("POST", "/-/work_items/7/discussions"),
    ("POST", f"/-/work_items/7/discussions/{_GL_FULL_SHA}/notes"),
    ("PUT", f"/-/work_items/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("PUT", f"/-/work_items/7/discussions/{_GL_FULL_SHA}"),
    ("POST", f"{_GL_GROUP}/-/work_items/7/notes"),
    ("PUT", f"{_GL_GROUP}/-/work_items/7/notes/9"),
    ("POST", f"{_GL_GROUP}%2Fsub/-/work_items/7/discussions"),
    ("POST", f"{_GL_GROUP}/-/work_items/7/discussions/{_GL_FULL_SHA}/notes"),
    ("PUT", f"{_GL_GROUP}/-/work_items/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("PUT", f"{_GL_GROUP}/-/work_items/7/discussions/{_GL_FULL_SHA}"),
]

GITLAB_MUST_DENY = [
    # ── Repository and commits ──
    # an arbitrary RE2 expression has no bounded grammar
    ("GET", "/repository/branches?regex=%5Efeature"),
    ("GET", "/repository/branches?sort=NAME_ASC"),
    ("GET", "/repository/branches?search=a+b"),
    ("GET", "/repository/archive?exclude_paths=vendor"),
    ("GET", "/repository/archive?format=ZIP"),
    ("GET", "/repository/archive.ZIP"),
    ("GET", "/repository/archive.rar"),
    ("GET", "/repository/archive?include_lfs_blobs=false"),
    # the changelog POST commits to the repository
    ("POST", "/repository/changelog"),
    ("GET", "/repository/changelog?version=latest"),
    ("GET", "/repository/changelog?from=main&version=1.0.0"),
    # creating a commit status can create a pipeline
    ("POST", f"/statuses/{_GL_SHA}"),
    ("POST", f"/repository/commits/{_GL_SHA}/statuses"),
    # comparing against another project would read its history
    ("GET", "/repository/compare?from=main&from_project_id=9&to=main"),
    # GitLab resolves the blob segment as a revision expression
    ("GET", "/repository/blobs/main/raw"),
    ("GET", "/repository/blobs/HEAD:config.yml/raw"),
    ("GET", "/repository/blobs/HEAD%3Aconfig.yml/raw"),
    ("GET", "/repository/commits/main/statuses"),
    ("GET", "/repository/commits/main/discussions"),
    ("GET", f"/repository/commits/{_GL_SHA}/discussions/abc"),
    ("GET", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA.upper()}"),
    ("DELETE", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA}/notes/9"),
    # traversal, plain or encoded, and encodings other than a single %2F
    ("GET", "/repository/files/../../etc%2Fpasswd/raw"),
    ("GET", "/repository/files/lib%2F..%2Fapp.rb/raw"),
    ("GET", "/repository/files/lib%2F%2e%2e%2Fapp.rb/raw"),
    ("GET", "/repository/files/lib%252Fapp.rb/raw"),
    ("GET", "/repository/files/lib%5Capp.rb/raw"),
    ("GET", "/repository/tags/release%2F..%2Fv1"),
    ("GET", "/protected_branches/release%25"),
    ("GET", "/repository/tags/release/1.0"),
    # case and value variants
    ("GET", "/repository/files/lib%2Fapp.rb/raw?lfs=TRUE"),
    ("GET", "/repository/files/lib%2Fapp.rb/blame?range%5Bstart%5D=0&ref=main"),
    ("GET", "/repository/files/lib%2Fapp.rb/blame?range%5Bother%5D=1&ref=main"),
    ("GET", f"/repository/commits/{_GL_SHA}/merge_requests?state=all"),
    ("GET", f"/repository/commits/{_GL_SHA}/merge_requests?state=Opened"),
    ("GET", f"/repository/commits/{_GL_SHA}/refs?type=Branch"),
    ("GET", f"/repository/commits/{_GL_SHA}/statuses?name=" + "a" * 101),
    ("GET", f"/repository/commits/{_GL_SHA}/statuses?order_by=name"),
    ("GET", "/repository/tree?pagination=none&recursive=true"),
    ("GET", "/repository/tree?pagination=KEYSET"),
    ("GET", "/repository/tree?page_token=main"),
    ("GET", "/repository/diverging_commits?from=main&max_count=0&to=x"),
    ("GET", "/repository/diverging_commits?from=main&max_count=10000&to=x"),
    ("GET", "/repository/tags?order_by=Name"),
    # repository writes, and protection changes
    ("POST", "/repository/commits"),
    ("POST", "/repository/branches"),
    ("POST", "/repository/tags"),
    ("DELETE", "/repository/tags/v1.2.0"),
    ("POST", "/protected_branches"),
    ("PATCH", "/protected_branches/main"),
    ("DELETE", "/protected_tags/v*"),
    # out of scope
    ("GET", "/api/v4/projects/other%2Fproject/repository/archive.zip"),
    ("GET", f"/api/v4/projects/other%2Fproject/repository/blobs/{_GL_SHA}/raw"),

    # ── Issues and merge requests ──
    # issues and MRs from any project the token can read
    ("GET", "/issues/7/links"),
    ("GET", "/issues/7/links/3"),
    ("GET", "/issues/7/related_merge_requests"),
    ("GET", "/merge_requests/7/closes_issues"),
    ("GET", "/merge_requests/7/related_issues"),
    ("GET", "/merge_requests/7/blocks"),
    ("GET", "/merge_requests/7/blocks/3"),
    ("GET", "/merge_requests/7/blockees"),
    # admin-only; the author's IP address and user agent
    ("GET", "/issues/7/user_agent_detail"),
    # not needed (incident screenshots and external links)
    ("GET", "/issues/7/metric_images"),
    # the token user's to-do state, not issue data
    ("GET", "/issues/7/current_user_todos"),
    # move/clone the issue into another project
    ("POST", "/issues/7/move"),
    ("POST", "/issues/7/clone"),
    # writes the merge ref; external status check URLs; merge, rebase, approval
    ("GET", "/merge_requests/7/merge_ref"),
    ("GET", "/merge_requests/7/status_checks"),
    ("GET", "/external_status_checks"),
    ("PUT", "/merge_requests/7/merge"),
    ("PUT", "/merge_requests/7/rebase"),
    ("POST", "/merge_requests/7/approve"),
    ("POST", "/merge_requests/7/unapprove"),
    ("POST", "/merge_requests/7/approvals"),
    ("PUT", "/merge_requests/7/approvals"),
    # no DELETE anywhere
    ("DELETE", "/issues/7"),
    ("DELETE", "/merge_requests/7"),
    ("DELETE", "/issues/7/notes/9"),
    ("DELETE", f"/merge_requests/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("DELETE", "/issues/7/award_emoji/123"),
    ("DELETE", "/merge_requests/7/notes/9/award_emoji/123"),
    ("DELETE", "/merge_requests/7/draft_notes/9"),
    # left-out and undeclared parameters
    ("GET", "/merge_requests/7/changes?access_raw_diffs=true"),
    ("GET", "/merge_requests?with_merge_status_recheck=true"),
    ("GET", "/merge_requests?not%5Bsource_branch%5D=main"),
    ("GET", "/merge_requests?not%5Btarget_branch%5D=main"),
    ("GET", "/issues?non_archived=true"),
    ("GET", "/issues?scope=all"),
    ("GET", "/issues_statistics?state=opened"),
    ("GET", "/issues_statistics?page=2"),
    ("GET", "/merge_requests/7/draft_notes?page=2"),
    ("GET", "/merge_requests/7/approvals?x=1"),
    # events that exist for issues only
    ("GET", "/merge_requests/7/resource_iteration_events"),
    ("GET", "/merge_requests/7/resource_weight_events"),
    ("GET", "/issues/7/resource_other_events"),
    # case and encoding variants of the new enums and ids
    ("GET", "/issues?health_status=On_track"),
    ("GET", "/issues?health_status=AT_RISK"),
    ("GET", "/issues?due_date=Today"),
    ("GET", "/issues?milestone_id=any"),
    ("GET", "/issues?pagination=KEYSET"),
    ("GET", "/issues?pagination=none"),
    ("GET", "/issues?epic_id=none"),
    ("GET", "/issues?weight=12345"),
    ("GET", "/issues?my_reaction_emoji=Thumbsup"),
    ("GET", "/issues?iids%5B%5D=1%2C2"),
    ("GET", "/issues?iids=1"),
    ("GET", "/issues?cursor=" + "a" * 1025),
    ("GET", "/issues?cursor=eyJ%2Fa"),
    ("GET", "/issues?iteration_title=" + "a" * 101),
    ("GET", "/issues/7/notes?activity_filter=ALL_NOTES"),
    ("GET", "/merge_requests?view=Simple"),
    ("GET", "/merge_requests?draft=yes"),
    ("GET", "/merge_requests?in=notes"),
    ("GET", "/merge_requests?source_project_id=abc"),
    ("GET", "/merge_requests?not%5Breviewer_id%5D=Any"),
    ("GET", "/merge_requests/7/changes?unidiff=TRUE"),
    ("GET", "/issues/7/discussions/abc"),
    ("GET", f"/issues/7/discussions/{_GL_FULL_SHA.upper()}/notes"),
    ("GET", "/issues/7/notes/abc"),
    ("GET", "/issues/abc/notes"),
    ("GET", "/issues/7/award_emoji/thumbsup"),
    ("GET", "/merge_requests/7/resource_label_events/abc"),
    # out of scope
    ("GET", "/api/v4/projects/other%2Fproject/issues/7/notes"),
    ("GET", "/api/v4/projects/other%2Fproject/merge_requests/7/approvals"),
    ("GET", "/api/v4/projects/other%2Fproject/issues_statistics"),

    # ── CI ──
    # the variables a job exported, and reports that quote secrets or the
    # scanner's credentials
    ("GET", "/jobs/456/artifacts?file_type=dotenv"),
    ("GET", "/jobs/456/artifacts?file_type=DOTENV"),
    ("GET", "/jobs/456/artifacts?file_type=Dotenv"),
    ("GET", "/jobs/456/artifacts?file_type=dotenv%00"),
    ("GET", "/jobs/456/artifacts?file_type=archive&file_type=dotenv"),
    ("GET", "/jobs/456/artifacts?file_type=secret_detection"),
    ("GET", "/jobs/456/artifacts?file_type=dast"),
    ("GET", "/jobs/456/artifacts?file_type=api_fuzzing"),
    # a credential, and a direct object-storage URL
    ("GET", "/jobs/456/artifacts?job_token=abc"),
    ("GET", "/jobs/456/artifacts?download_mode=direct"),
    ("GET", "/jobs/456/artifacts/tree?job_token=abc"),
    ("GET", "/jobs/456/artifacts/coverage/index.html?job_token=abc"),
    ("GET", "/jobs/artifacts/main/raw/dist/app.tar.gz?job=build&job_token=abc"),
    ("GET", "/jobs/artifacts/main/download?job=build&job_token=abc"),
    ("GET", "/jobs/artifacts/main/download?download_mode=direct&job=build"),
    ("GET", "/jobs/artifacts/main/raw/a?job=build&search_recent_successful_pipelines=1"),
    ("GET", "/jobs/456/artifacts/coverage%252Findex.html"),
    ("GET", "/jobs/456/trace?byte_offset=-1"),
    ("GET", "/jobs/456/trace?byte_limit=0"),
    ("GET", "/jobs?scope%5B%5D=Failed"),
    ("GET", "/jobs?scope%5Bx%5D=failed"),
    ("GET", "/jobs?ref=a%3Bb"),
    # pipeline variables and single schedules (with their variables)
    ("GET", "/pipelines/123/variables"),
    ("GET", "/pipeline_schedules/9"),
    ("GET", "/pipeline_schedules/9/variables"),
    ("GET", "/pipeline_schedules/9/variables/KEY"),
    # MRs of any project's deployment: GitLab doesn't check the project
    ("GET", "/deployments/9/merge_requests"),
    ("GET", "/environments?search=ab"),
    ("GET", "/environments?states=Available"),
    ("GET", "/deployments?status=SUCCESS"),
    ("GET", "/deployments?order_by=ref"),
    # anything that starts, stops or removes a pipeline, job or deployment
    ("POST", "/pipeline"),
    ("POST", "/pipelines"),
    ("POST", "/pipelines/123/retry"),
    ("POST", "/pipelines/123/cancel"),
    ("DELETE", "/pipelines/123"),
    ("POST", "/jobs/456/play"),
    ("POST", "/jobs/456/retry"),
    ("POST", "/jobs/456/cancel"),
    ("POST", "/jobs/456/erase"),
    ("DELETE", "/jobs/456/artifacts"),
    ("POST", "/jobs/456/artifacts/keep"),
    ("POST", "/environments"),
    ("POST", "/environments/9/stop"),
    ("PUT", "/environments/9"),
    ("POST", "/deployments"),
    ("PUT", "/deployments/9"),
    ("POST", "/deployments/9/approval"),
    ("POST", "/trigger/pipeline"),

    # ── Project ──
    # objects outside the project: forks, groups, share/transfer targets
    ("GET", "/forks"),
    ("GET", "/forks?owned=true"),
    ("GET", "/Forks"),
    ("GET", "/groups"),
    ("GET", "/groups?with_shared=true"),
    ("GET", "/invited_groups"),
    ("GET", "/share_locations"),
    ("GET", "/transfer_locations"),
    # secrets, tokens and integrations
    ("GET", "/job_token_scope"),
    ("GET", "/job_token_scope/allowlist"),
    ("GET", "/job_token_scope/groups_allowlist"),
    ("GET", "/variables"),
    ("GET", "/variables/KEY"),
    ("GET", "/hooks"),
    ("GET", "/hooks/9"),
    ("GET", "/integrations"),
    ("GET", "/integrations/slack"),
    ("GET", "/services/slack"),
    ("GET", "/deploy_keys"),
    ("GET", "/deploy_tokens"),
    ("GET", "/access_tokens"),
    ("GET", "/triggers"),
    ("GET", "/secure_files"),
    ("GET", "/secure_files/9/download"),
    ("GET", "/terraform/state/production"),
    ("GET", "/cluster_agents"),
    ("GET", "/cluster_agents/9/tokens"),
    ("GET", "/runners"),
    ("GET", "/error_tracking/settings"),
    ("GET", "/error_tracking/client_keys"),
    ("GET", "/remote_mirrors"),
    # uploads and exports (the whole project, or any uploaded file)
    ("GET", "/uploads"),
    ("GET", f"/uploads/{_GL_FULL_SHA[:32]}/file.png"),
    ("GET", "/export"),
    ("GET", "/export/download"),
    ("GET", "/export_relations/status"),
    ("POST", "/export"),
    # admin-only; the snippet author's IP address and user agent
    ("GET", "/snippets/9/user_agent_detail"),
    # left-out parameters
    ("GET", "/members?skip_users%5B%5D=17"),
    ("GET", "/members?query=jane"),
    ("GET", "/members/all?with_saml_identity=true"),
    ("GET", "/members?with_saml_identity=true"),
    ("GET", "/members?show_seat_info=true"),
    ("GET", "/members/all?show_seat_info=true"),
    ("GET", "/users?skip_users%5B%5D=17"),
    ("GET", "/milestones?include_ancestors=TRUE"),
    ("GET", "/milestones?state=Active"),
    ("GET", "/milestones?sort=title_asc"),
    ("GET", "/milestones?iids=3"),
    ("GET", "/labels/bug?with_counts=true"),
    ("GET", "/labels/a%252Fb"),
    ("GET", "/labels/a/b"),
    ("GET", "/events?action=bogus"),
    ("GET", "/events?action=Pushed"),
    ("GET", "/events?target_type=epic"),
    ("GET", "/events?after=2026-10-01T00%3A00%3A00Z"),
    ("GET", "/releases?include_html_description=true"),
    ("GET", "/releases/v1.2.0?include_html_description=true"),
    ("GET", "/releases/release/1.0"),
    ("GET", "/wikis/home?render_html=true"),
    ("GET", "/wikis/home?version=main"),
    ("GET", "/wikis/home?version=0123ABCD"),
    ("GET", "/wikis?render_html=true"),
    ("GET", "/snippets/9/files/main/dir/config.yml/raw"),
    ("GET", "/boards?search=x"),
    # search: work items, regex, and undeclared parameters GitLab reads
    ("GET", "/search?scope=work_items&search=x"),
    ("GET", "/-/search?scope=work_items&search=x"),
    ("GET", "/search?scope=Issues&search=x"),
    ("GET", "/search?scope=projects&search=x"),
    ("GET", "/search?regex=true&scope=blobs&search=x"),
    ("GET", "/search?regex=false&scope=blobs&search=x"),
    ("GET", "/search?order_by=created_at&scope=issues&search=x"),
    ("GET", "/search?scope=issues&search=x&sort=asc"),
    ("GET", "/search?scope=blobs&search=x&search_type=zoekt"),
    ("GET", "/search?include_archived=true&scope=blobs&search=x"),
    ("GET", "/search?scope=work_items&search=x&type%5B%5D=issue"),
    ("GET", "/search?scope=issues&search=" + "a" * 101),
    ("GET", "/search?scope=issues&search=a%0Ab"),
    ("GET", "/search?num_context_lines=100&scope=blobs&search=x"),
    # writes: no label, milestone, wiki, snippet, release, member or board edits
    ("POST", "/labels"),
    ("PUT", "/labels/bug"),
    ("POST", "/milestones"),
    ("PUT", "/milestones/3"),
    ("POST", "/wikis"),
    ("PUT", "/wikis/home"),
    ("POST", "/snippets"),
    ("PUT", "/snippets/9"),
    ("POST", "/snippets/9/notes"),
    ("POST", "/releases"),
    ("PUT", "/releases/v1.2.0"),
    ("POST", "/releases/v1.2.0/assets/links"),
    ("POST", "/members"),
    ("PUT", "/members/17"),
    ("POST", "/boards"),
    ("DELETE", "/snippets/9"),
    ("DELETE", "/members/17"),
    # out of scope
    ("GET", "/api/v4/projects/other%2Fproject/jobs/456/artifacts"),
    ("GET", "/api/v4/projects/other%2Fproject/search?scope=issues&search=x"),
    ("GET", "/api/v4/projects/other%2Fproject/members/all"),
    ("GET", "/api/v4/projects/other%2Fproject/snippets/9/raw"),

    # ── Work items ──
    # items that can be in other projects or groups, or e-mail addresses
    ("GET", "/-/work_items/7/children"),
    ("GET", "/-/work_items/7/linked_items"),
    ("GET", "/-/work_items/7/closing_merge_requests"),
    ("GET", "/-/work_items/7/related_merge_requests"),
    ("GET", "/-/work_items/7/current_user_todos"),
    ("GET", "/-/work_items/7/email_participants"),
    # no create/update/delete, not even under write: true (the response
    # renders the features the body names, hierarchy included)
    ("POST", "/-/work_items"),
    ("PATCH", "/-/work_items/7"),
    ("PUT", "/-/work_items/7"),
    ("DELETE", "/-/work_items/7"),
    ("POST", "/-/work_items/7/children/12"),
    ("DELETE", "/-/work_items/7/notes/9"),
    # routes that don't exist for work items
    ("GET", "/-/work_items/7/award_emoji/3"),
    ("GET", "/-/work_items/7/notes/9/award_emoji"),
    ("GET", "/-/work_items/7/resource_label_events"),
    # the id is the iid, numeric
    ("GET", "/-/work_items/gid%3A%2F%2Fgitlab%2FWorkItem%2F12"),
    ("GET", "/-/work_items/abc"),
    # features: hierarchy (the parent) and start_and_due_date (the item or
    # milestone the dates come from) can be outside the scope, in any
    # spelling GitLab folds to them, alone, in a list, or repeated
    ("GET", "/-/work_items?features=hierarchy"),
    ("GET", "/-/work_items?features=start_and_due_date"),
    ("GET", "/-/work_items/7?features=hierarchy"),
    ("GET", "/-/work_items/7?features=start_and_due_date"),
    ("GET", "/-/work_items?features=Hierarchy"),
    ("GET", "/-/work_items?features=HIERARCHY"),
    ("GET", "/-/work_items?features=%68ierarchy"),
    ("GET", "/-/work_items?%66eatures=hierarchy"),
    ("GET", "/-/work_items?features=labels,hierarchy"),
    ("GET", "/-/work_items?features=labels%2Chierarchy"),
    ("GET", "/-/work_items?features=labels,+hierarchy"),
    ("GET", "/-/work_items?features=labels,%20hierarchy"),
    ("GET", "/-/work_items?features=labels,hierarchy%20"),
    ("GET", "/-/work_items?features=labels,%09hierarchy"),
    ("GET", "/-/work_items?features=labels&features=hierarchy"),
    ("GET", "/-/work_items?features=hierarchy&features=labels"),
    ("GET", "/-/work_items/7?features=labels&features=Start_And_Due_Date"),
    ("GET", "/-/work_items?features%5B%5D=hierarchy"),
    ("GET", "/-/work_items?features[]=labels"),
    ("GET", "/-/work_items?features%5B%5D=labels"),
    ("GET", "/-/work_items?features%5Bhierarchy%5D=1"),
    ("GET", "/-/work_items?features=Labels"),
    ("GET", "/-/work_items?features=labels;hierarchy"),
    ("GET", "/-/work_items?label_name=bug;features=hierarchy"),
    ("GET", "/-/work_items?search=x;features=hierarchy"),
    ("GET", "/-/work_items?features=labels,,hierarchy"),
    # fields: e-mail addresses, the incoming-email token, other items
    ("GET", "/-/work_items?fields=external_author"),
    ("GET", "/-/work_items?fields=create_note_email"),
    ("GET", "/-/work_items/7?fields=moved_to_id"),
    ("GET", "/-/work_items/7?fields=moved_to_work_item_url"),
    ("GET", "/-/work_items/7?fields=duplicated_to_work_item_url"),
    ("GET", "/-/work_items?fields=title,External_Author"),
    ("GET", "/-/work_items?fields=title%2Ccreate_note_email"),
    ("GET", "/-/work_items?fields=title&fields=external_author"),
    ("GET", "/-/work_items?fields%5B%5D=title"),
    # other values and parameters
    ("GET", "/-/work_items?page=2"),
    ("GET", "/-/work_items?pagination=offset"),
    ("GET", "/-/work_items?cursor=eyJp%2BZCI6"),
    ("GET", "/-/work_items?subscribed=explicitly_subscribed"),
    ("GET", "/-/work_items?state=Opened"),
    ("GET", "/-/work_items?include_ancestors=true"),
    ("GET", "/-/work_items?include_descendants=true"),
    ("GET", "/-/work_items?label_name%5B%5D=bug"),
    ("GET", "/-/work_items/7/notes?page=2"),
    # the unencoded full path GitLab also routes, and the namespaces prefix
    # (it resolves project namespaces as well)
    ("GET", "/api/v4/projects/team/backend/-/work_items"),
    ("GET", "/api/v4/projects/team/backend/-/work_items/7"),
    ("GET", "/api/v4/projects/team/sandbox/app/-/work_items"),
    ("GET", "/api/v4/namespaces/team%2Fbackend/-/work_items"),
    ("GET", "/api/v4/namespaces/team%2Fbackend/-/work_items/7"),
    ("GET", "/api/v4/namespaces/team%2Fsandbox/-/work_items"),
    ("GET", "/api/v4/namespaces/team/sandbox/-/work_items"),
    ("GET", "/api/v4/projects/other%2Fproject/-/work_items"),
    ("GET", "/api/v4/projects/team%2Fbackend/-/Work_Items"),
    ("GET", "/api/v4/projects/team%2Fbackend/work_items"),

    # ── Groups (scope.groups) ──
    # the group itself embeds projects shared into it (with_projects defaults
    # to true) and the groups it is shared with
    ("GET", _GL_GROUP),
    ("GET", f"{_GL_GROUP}?with_projects=false"),
    ("GET", f"{_GL_GROUP}%2Fsub"),
    # projects and groups outside the subtree
    ("GET", f"{_GL_GROUP}/projects/shared"),
    ("GET", f"{_GL_GROUP}/groups/shared"),
    ("GET", f"{_GL_GROUP}/invited_groups"),
    # the deprecated epics REST (epic children come from any hierarchy)
    ("GET", f"{_GL_GROUP}/epics"),
    ("GET", f"{_GL_GROUP}/-/epics"),
    ("GET", f"{_GL_GROUP}/epics/3"),
    ("GET", f"{_GL_GROUP}/epics/3/issues"),
    ("GET", f"{_GL_GROUP}/epics/3/epics"),
    ("GET", f"{_GL_GROUP}/epics/3/related_epics"),
    ("POST", f"{_GL_GROUP}/epics"),
    # secrets, tokens, integrations, infrastructure
    ("GET", f"{_GL_GROUP}/variables"),
    ("GET", f"{_GL_GROUP}/variables/KEY"),
    ("GET", f"{_GL_GROUP}/hooks"),
    ("GET", f"{_GL_GROUP}/hooks/9"),
    ("GET", f"{_GL_GROUP}/access_tokens"),
    ("GET", f"{_GL_GROUP}/deploy_tokens"),
    ("GET", f"{_GL_GROUP}/runners"),
    ("GET", f"{_GL_GROUP}/clusters"),
    ("GET", f"{_GL_GROUP}/integrations"),
    ("GET", f"{_GL_GROUP}/integrations/slack"),
    # outside the subtree: other groups, an ancestor, a prefix-confusion
    # sibling, a numeric id (not resolved for groups), other encodings
    ("GET", "/api/v4/groups/other%2Fgroup/issues"),
    ("GET", "/api/v4/groups/team/issues"),
    ("GET", "/api/v4/groups/team/members/all"),
    ("GET", "/api/v4/groups/team%2Fsandbox-evil/issues"),
    ("GET", "/api/v4/groups/team%2Fsandboxx/merge_requests"),
    ("GET", "/api/v4/groups/123/issues"),
    ("GET", "/api/v4/groups/team/sandbox/issues"),
    ("GET", "/api/v4/groups/team%252Fsandbox/issues"),
    ("GET", f"{_GL_GROUP}%2F..%2F..%2Fother/issues"),
    ("GET", f"{_GL_GROUP}%2F%2e%2e%2Fother/issues"),
    ("GET", f"{_GL_GROUP}%2F/issues"),
    # case variants of routes and values
    ("GET", f"{_GL_GROUP}/Issues"),
    ("GET", f"{_GL_GROUP}/MERGE_REQUESTS"),
    ("GET", f"{_GL_GROUP}/Epics"),
    ("GET", f"{_GL_GROUP}/subgroups?order_by=Name"),
    ("GET", f"{_GL_GROUP}/labels?only_group_labels=TRUE"),
    ("GET", f"{_GL_GROUP}/issues?non_archived=True"),
    # refused parameters
    ("GET", f"{_GL_GROUP}/subgroups?top_level_only=true"),
    ("GET", f"{_GL_GROUP}/subgroups?all_available=true"),
    ("GET", f"{_GL_GROUP}/descendant_groups?all_available=false"),
    ("GET", f"{_GL_GROUP}/subgroups?top_level_only=false"),
    ("GET", f"{_GL_GROUP}/descendant_groups?top_level_only=true"),
    ("GET", f"{_GL_GROUP}/subgroups?statistics=true"),
    ("GET", f"{_GL_GROUP}/subgroups?with_custom_attributes=true"),
    ("GET", f"{_GL_GROUP}/subgroups?custom_attributes%5Bkey%5D=v"),
    ("GET", f"{_GL_GROUP}/subgroups?repository_storage=default"),
    ("GET", f"{_GL_GROUP}/subgroups?include_parent_shared_groups=true"),
    ("GET", f"{_GL_GROUP}/milestones?include_descendants=true"),
    ("GET", f"{_GL_GROUP}/labels?with_counts=true"),
    ("GET", f"{_GL_GROUP}/labels/bug?with_counts=true"),
    ("GET", f"{_GL_GROUP}/members?skip_users%5B%5D=17"),
    ("GET", f"{_GL_GROUP}/members/all?skip_users%5B%5D=17"),
    ("GET", f"{_GL_GROUP}/members?with_saml_identity=true"),
    ("GET", f"{_GL_GROUP}/members/all?show_seat_info=true"),
    ("GET", f"{_GL_GROUP}/members?query=jane"),
    ("GET", f"{_GL_GROUP}/members/all?query=jane"),
    ("GET", f"{_GL_GROUP}/merge_requests?with_merge_status_recheck=true"),
    ("GET", f"{_GL_GROUP}/wikis?render_html=true"),
    ("GET", f"{_GL_GROUP}/wikis/home?render_html=true"),
    ("GET", f"{_GL_GROUP}/wikis/home?version=main"),
    ("GET", f"{_GL_GROUP}/releases?include_html_description=true"),
    ("GET", f"{_GL_GROUP}/releases?order_by=released_at"),
    ("GET", f"{_GL_GROUP}/issues?pagination=keyset"),
    ("GET", f"{_GL_GROUP}/issues?scope=all"),
    # routes not opened at group level
    ("GET", f"{_GL_GROUP}/releases/v1.2.0"),
    ("GET", f"{_GL_GROUP}/issues/7"),
    ("GET", f"{_GL_GROUP}/milestones/3/burndown_events"),
    ("GET", f"{_GL_GROUP}/search?scope=issues&search=x"),
    ("GET", f"{_GL_GROUP}/audit_events"),
    ("GET", f"{_GL_GROUP}/export/download"),
    # no group writes, not even under write: true
    ("POST", f"{_GL_GROUP}/labels"),
    ("PUT", f"{_GL_GROUP}/labels/bug"),
    ("POST", f"{_GL_GROUP}/milestones"),
    ("PUT", f"{_GL_GROUP}/milestones/3"),
    ("POST", f"{_GL_GROUP}/members"),
    ("POST", f"{_GL_GROUP}/subgroups"),
    ("POST", f"{_GL_GROUP}/boards"),
    ("POST", f"{_GL_GROUP}/wikis"),
    ("DELETE", f"{_GL_GROUP}/members/17"),
    # work items: ancestors' items, cross-scope sub-routes, writes, the
    # unencoded path and other groups
    ("GET", f"{_GL_GROUP}/-/work_items?include_ancestors=true"),
    ("GET", f"{_GL_GROUP}/-/work_items?include_ancestors=false"),
    ("GET", f"{_GL_GROUP}/-/work_items?features=hierarchy"),
    ("GET", f"{_GL_GROUP}/-/work_items/7?features=Start_and_due_date"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/children"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/linked_items"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/closing_merge_requests"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/related_merge_requests"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/current_user_todos"),
    ("GET", f"{_GL_GROUP}/-/work_items/7/email_participants"),
    ("POST", f"{_GL_GROUP}/-/work_items"),
    ("PATCH", f"{_GL_GROUP}/-/work_items/7"),
    ("DELETE", f"{_GL_GROUP}/-/work_items/7"),
    ("GET", "/api/v4/groups/team/sandbox/-/work_items"),
    ("GET", "/api/v4/groups/team/-/work_items"),
    ("GET", "/api/v4/groups/other%2Fgroup/-/work_items"),

    # ── Writes (write: true) ──
    # every DELETE in the comment families
    ("DELETE", "/merge_requests/7/notes/9"),
    ("DELETE", f"/issues/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("DELETE", "/issues/7/notes/9/award_emoji/123"),
    ("DELETE", "/merge_requests/7/award_emoji/123"),
    ("DELETE", f"/repository/commits/{_GL_SHA}/comments/9"),
    ("DELETE", "/-/work_items/7/notes/9"),
    ("DELETE", f"/-/work_items/7/discussions/{_GL_FULL_SHA}/notes/9"),
    ("DELETE", f"{_GL_GROUP}/-/work_items/7/notes/9"),
    ("DELETE", "/merge_requests/7/draft_notes/9/publish"),
    # snippet and wiki comments, work item award emoji and to-dos: not asked for
    ("PUT", "/snippets/9/notes/3"),
    ("POST", "/snippets/9/discussions"),
    ("POST", f"/snippets/9/discussions/{_GL_FULL_SHA}/notes"),
    ("POST", "/snippets/9/award_emoji"),
    ("POST", "/snippets/9/notes/3/award_emoji"),
    ("POST", "/wiki_pages/9/notes"),
    ("POST", "/-/work_items/7/award_emoji"),
    ("POST", "/-/work_items/7/todo"),
    # commits have no resolvable discussions and no notes route; commit
    # comments take a hex SHA only
    ("PUT", f"/repository/commits/{_GL_SHA}/discussions/{_GL_FULL_SHA}"),
    ("POST", f"/repository/commits/{_GL_SHA}/notes"),
    ("POST", "/repository/commits/main/comments"),
    ("POST", "/repository/commits/main/discussions"),
    ("PUT", f"/repository/commits/{_GL_SHA}/comments/9"),
    # malformed discussion and note ids
    ("PUT", f"/issues/7/discussions/{_GL_FULL_SHA.upper()}"),
    ("POST", "/merge_requests/7/discussions/abc/notes"),
    ("PUT", "/issues/7/notes/abc"),
    ("PUT", "/merge_requests/7/draft_notes/bulk_publish"),
    # uploads: POST to the collection only
    ("PUT", "/uploads"),
    ("POST", f"/uploads/{_GL_FULL_SHA[:32]}/file.png"),
    ("POST", "/uploads/authorize"),
    ("POST", f"{_GL_GROUP}/uploads"),
    ("POST", "/uploads?file=x"),
    # writes with a query string
    ("POST", "/issues/7/notes?body=hello"),
    ("PUT", f"/merge_requests/7/discussions/{_GL_FULL_SHA}?resolved=true"),
    # wrong methods on the allowed routes
    ("PATCH", "/merge_requests/7/notes/9"),
    ("PUT", "/merge_requests/7/draft_notes"),
    ("POST", "/merge_requests/7/draft_notes/9/publish"),
    ("PUT", "/merge_requests/7/todo"),
    # label subscriptions
    ("POST", "/labels/bug/subscribe"),
    ("POST", "/labels/12/unsubscribe"),
    # merging, rebasing, approving and anything that starts a pipeline
    ("POST", "/merge_requests/7/merge"),
    ("POST", "/merge_requests/7/cancel_merge_when_pipeline_succeeds"),
    ("POST", "/merge_requests/7/cancel_auto_merge"),
    ("POST", "/merge_requests/7/pipelines"),
    ("PUT", "/merge_requests/7/reset_approvals"),
    ("POST", "/merge_requests/7/approval_rules"),
    ("POST", "/merge_requests/7/status_check_responses"),
    ("POST", "/merge_requests/7/suggested_reviewers"),
    # cross-project links and MR dependencies; context commits
    ("POST", "/issues/7/links"),
    ("DELETE", "/issues/7/links/3"),
    ("PUT", "/issues/7/reorder"),
    ("POST", "/issues/7/metric_images"),
    ("POST", "/merge_requests/7/blocks"),
    ("POST", "/merge_requests/7/context_commits"),
    ("DELETE", "/merge_requests/7/context_commits"),
    # repository writes
    ("POST", f"/repository/commits/{_GL_SHA}/cherry_pick"),
    ("POST", f"/repository/commits/{_GL_SHA}/revert"),
    ("POST", "/repository/files/README.md"),
    ("PUT", "/repository/files/README.md"),
    # work item create/update and children writes, group included
    ("PUT", "/-/work_items/7/children/12"),
    ("POST", f"{_GL_GROUP}/-/work_items/7/children/12"),
    # comment writes under other projects and groups, or the unencoded path
    ("POST", "/api/v4/projects/other%2Fproject/issues/7/notes"),
    ("POST", "/api/v4/projects/other%2Fproject/merge_requests/7/discussions"),
    ("POST", "/api/v4/projects/team/backend/-/work_items/7/notes"),
    ("POST", "/api/v4/groups/other%2Fgroup/-/work_items/7/notes"),
    ("POST", "/api/v4/namespaces/team%2Fsandbox/-/work_items/7/notes"),
    ("POST", f"{_GL_GROUP}/issues/7/notes"),
]


def _gl_table_path(path):
    return path if path.startswith("/api/") else _GL_PROJECT + path


class TestScopedGitLabRules:
    @pytest.mark.parametrize("method,path", GITLAB_MUST_ALLOW)
    def test_must_allow_table(self, method, path):
        flags = {} if method in ("GET", "HEAD") else {"write": True}
        result = _gitlab_eval(_GL_TABLE_SCOPE, flags, method, _gl_table_path(path),
                              content_type="application/json")
        assert isinstance(result, registries.Allowed), result

    @pytest.mark.parametrize("method,path", GITLAB_MUST_DENY)
    def test_must_deny_table(self, method, path):
        result = _gitlab_eval(_GL_TABLE_SCOPE, {"write": True}, method,
                              _gl_table_path(path), content_type="application/json")
        assert isinstance(result, registries.Violation)

    def test_no_query_value_can_smuggle_a_parameter(self):
        # Rack 2 splits a query on ';' as well as '&', but the proxy's
        # parse_qsl only splits on '&'. A value grammar accepting both ';'
        # and '=' would let "x;regex=true" reach GitLab as an unchecked
        # second parameter.
        out = services._gitlab_rules(
            {"projects": re.escape("team/backend"), "groups": re.escape("team/sandbox")},
            {"write": True}, "gitlab.example.com")
        rules = next(iter(out.values()))["rules"]
        smuggling = sorted({(key, rule["path"])
                            for rule in rules
                            for key, pattern in (rule["query"] or {}).items()
                            if re.fullmatch(pattern, "x;regex=true")})
        assert smuggling == []

    def test_project_search_refuses_semicolon(self):
        result = _gitlab_eval(_GL_TABLE_SCOPE, {}, "GET",
                              _GL_PROJECT + "/search?scope=blobs&search=x%3Bregex%3Dtrue")
        assert isinstance(result, registries.Violation)
        result = _gitlab_eval(_GL_TABLE_SCOPE, {}, "GET",
                              _GL_PROJECT + "/search?scope=blobs&search=x;regex=true")
        assert isinstance(result, registries.Violation)

    def test_percent_encoded_project_in_scope_allowed(self):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/team%2Fbackend")
        assert isinstance(result, registries.Allowed)

    def test_percent_encoded_project_out_of_scope_denied(self):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/other%2Fproject")
        assert isinstance(result, registries.Violation)

    def test_group_scope_allows_any_project_under_it(self):
        scope = {"groups": ["team/sandbox"]}
        allowed = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/team%2Fsandbox%2Fanysub")
        evil = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/team%2Fsandbox-evil%2Fx")
        assert isinstance(allowed, registries.Allowed)
        assert isinstance(evil, registries.Violation)

    @pytest.mark.parametrize("project", [
        "team%2Fsandbox%2Fsub%2Fproj",
        "team%2Fsandbox%2Fa%2Fb%2Fc%2Fproj",
        "team%2Fsandbox%2F" + "%2F".join(f"s{i}" for i in range(19)) + "%2Fproj",
    ])
    def test_group_scope_covers_subgroups(self, project):
        scope = {"groups": ["team/sandbox"]}
        result = _gitlab_eval(scope, {}, "GET", f"/api/v4/projects/{project}/issues/1")
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("project", [
        "team%2Fsandbox",                           # the group itself isn't a project
        "team%2Fsandbox-evil%2Fsub%2Fproj",
        "team%2Fother%2Fsandbox%2Fproj",
        # deeper than GitLab's 20 group levels
        "team%2Fsandbox%2F" + "%2F".join(f"s{i}" for i in range(20)) + "%2Fproj",
    ])
    def test_group_scope_boundary(self, project):
        scope = {"groups": ["team/sandbox"]}
        result = _gitlab_eval(scope, {}, "GET", f"/api/v4/projects/{project}/issues/1")
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("path", [
        "/api/v4/groups/team%2Fsandbox/projects",
        "/api/v4/groups/team%2Fsandbox/projects?archived=false&include_subgroups=true"
        "&per_page=100",
        "/api/v4/groups/team%2Fsandbox%2Fsub/projects?order_by=last_activity_at&owned=true"
        "&page=2&per_page=30&sort=desc",
        "/api/v4/groups/team%2Fsandbox/projects?per_page=100&visibility=private"
        "&with_issues_enabled=true&with_shared=false",
        "/api/v4/groups/team%2Fsandbox/projects?archived=false&include_subgroups=true"
        "&per_page=100&with_programming_language=Go",
        "/api/v4/groups/team%2Fsandbox/projects?with_programming_language=C%2B%2B",
        "/api/v4/groups/team%2Fsandbox/projects?with_programming_language=Vim+Script",
    ])
    def test_group_projects_list_allowed(self, path):
        scope = {"groups": ["team/sandbox"]}
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("scope,method,path", [
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/team%2Fsandbox-evil/projects"),
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/team/projects"),
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/team%2Fsandbox"),
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/team%2Fsandbox/projects?x=1"),
        ({"groups": ["team/sandbox"]}, "GET",
         "/api/v4/groups/team%2Fsandbox/projects?with_programming_language=a%3Bb"),
        ({"groups": ["team/sandbox"]}, "GET",
         "/api/v4/groups/team%2Fsandbox/projects?with_programming_language=" + "a" * 65),
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/123/projects"),
        ({"groups": ["team/sandbox"]}, "POST", "/api/v4/groups/team%2Fsandbox/projects"),
        # a projects-only scope grants no group listing
        ({"projects": ["team/sandbox/proj"]}, "GET", "/api/v4/groups/team%2Fsandbox/projects"),
    ])
    def test_group_projects_list_denied(self, scope, method, path):
        result = _gitlab_eval(scope, {}, method, path)
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("path", [
        "/api/v4/groups/team%2Fsandbox/iterations?include_ancestors=true&state=current",
        "/api/v4/groups/team%2Fsandbox%2Fsub/iterations?include_ancestors=true"
        "&page=1&per_page=30",
        "/api/v4/groups/team%2Fsandbox/iterations?include_descendants=true&search=Sprint+4"
        "&state=opened",
    ])
    def test_group_iterations_allowed(self, path):
        scope = {"groups": ["team/sandbox"]}
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("scope,method,path", [
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/team%2Fsandbox-evil/iterations"),
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/team/iterations"),
        ({"groups": ["team/sandbox"]}, "GET",
         "/api/v4/groups/team%2Fsandbox/iterations?state=bogus"),
        ({"groups": ["team/sandbox"]}, "GET", "/api/v4/groups/team%2Fsandbox/iterations/3"),
        ({"groups": ["team/sandbox"]}, "POST", "/api/v4/groups/team%2Fsandbox/iterations"),
        # a projects-only scope grants no group iterations
        ({"projects": ["team/sandbox/proj"]}, "GET",
         "/api/v4/groups/team%2Fsandbox/iterations?state=current"),
    ])
    def test_group_iterations_denied(self, scope, method, path):
        result = _gitlab_eval(scope, {}, method, path)
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("scope,path,allowed", [
        ({"projects": ["team/backend"]},
         "/api/v4/projects/team%2Fbackend/iterations?include_ancestors=true&page=1"
         "&per_page=30", True),
        ({"groups": ["team/sandbox"]},
         "/api/v4/projects/team%2Fsandbox%2Fproj/iterations?state=current", True),
        ({"projects": ["team/backend"]},
         "/api/v4/projects/other%2Fproject/iterations", False),
        ({"projects": ["team/backend"]},
         "/api/v4/projects/team%2Fbackend/iterations?x=1", False),
    ])
    def test_project_iterations(self, scope, path, allowed):
        result = _gitlab_eval(scope, {}, "GET", path)
        expected = registries.Allowed if allowed else registries.Violation
        assert isinstance(result, expected)

    _GL_GROUP_READS = [(m, p) for m, p in GITLAB_MUST_ALLOW if p.startswith(_GL_GROUP)]

    @pytest.mark.parametrize("method,path", _GL_GROUP_READS)
    def test_group_reads_need_groups_scope(self, method, path):
        # A project with the group's very path doesn't open the group routes.
        scope = {"projects": ["team/sandbox", "team/backend"]}
        result = _gitlab_eval(scope, {"write": True}, method, path)
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("method,path", _GL_GROUP_READS)
    def test_group_reads_prefix_confusion(self, method, path):
        # With team scoped, team-evil (and its subgroups) is another group.
        scope = {"groups": ["team"]}
        flags = {} if method in ("GET", "HEAD") else {"write": True}
        assert isinstance(_gitlab_eval(scope, flags, method, path), registries.Allowed)
        evil = path.replace("/groups/team%2F", "/groups/team-evil%2F", 1)
        assert isinstance(_gitlab_eval(scope, {"write": True}, method, evil),
                          registries.Violation)
        top = path.replace("/groups/team%2Fsandbox", "/groups/team-evil", 1)
        assert isinstance(_gitlab_eval(scope, {"write": True}, method, top),
                          registries.Violation)

    def test_group_reads_case_variant_group_path(self):
        # GitLab resolves group paths case-insensitively, as the scope does.
        result = _gitlab_eval({"groups": ["team/sandbox"]}, {}, "GET",
                              "/api/v4/groups/Team%2FSandbox/issues")
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("query", [
        "ref_name=main",
        "ref_name=main&since=2026-10-01T00%3A00%3A00Z",
        "since=2026-10-01T00%3A00%3A00Z&until=2026-10-02T00%3A00%3A00%2B02%3A00",
        "path=src%2Fmain.go&ref_name=feature%2Fx&per_page=50&page=2",
        "author=Jane+Doe&first_parent=true&with_stats=true",
        "all=true&order=topo&trailers=true",
    ])
    def test_commit_list_allowed(self, query):
        scope = {"projects": ["team/backend"]}
        path = f"/api/v4/projects/team%2Fbackend/repository/commits?{query}"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("path", [
        "/api/v4/projects/team%2Fbackend/repository/commits?since=yesterday",
        "/api/v4/projects/team%2Fbackend/repository/commits?order=random",
        "/api/v4/projects/team%2Fbackend/repository/commits?author=" + "a" * 101,
        "/api/v4/projects/team%2Fbackend/repository/commits?x=1",
        "/api/v4/projects/other%2Fproject/repository/commits?since=2026-10-01T00%3A00%3A00Z",
    ])
    def test_commit_list_bad_params_denied(self, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("query", [
        "from=0123abcd&to=4567cdef",
        "from=main&to=feature%2Fx",
        "from=v1.0&straight=true&to=v1.1&unidiff=true",
    ])
    def test_compare_allowed(self, query):
        scope = {"projects": ["team/backend"]}
        path = f"/api/v4/projects/team%2Fbackend/repository/compare?{query}"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("path", [
        # comparing against another project would read its history
        "/api/v4/projects/team%2Fbackend/repository/compare?from=main"
        "&from_project_id=9&to=main",
        "/api/v4/projects/team%2Fbackend/repository/compare?from=main&straight=maybe&to=x",
        "/api/v4/projects/other%2Fproject/repository/compare?from=main&to=dev",
    ])
    def test_compare_denied(self, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    def test_traversal_denied(self):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(
            scope, {}, "GET", "/api/v4/projects/team%2Fbackend%2e%2e/x"
        )
        assert isinstance(result, registries.Violation)

    def test_current_user_allowed(self):
        # glab auth login/status verifies the token via GET /api/v4/user.
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", "/api/v4/user")
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("method,path", [
        ("GET", "/api/v4/user?x=1"),
        ("GET", "/api/v4/users"),
        ("GET", "/api/v4/user/keys"),
        ("GET", "/api/v4/users/1"),
        ("PUT", "/api/v4/user"),
    ])
    def test_current_user_rule_is_exact(self, method, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {"write": True}, method, path)
        assert isinstance(result, registries.Violation)

    # Query encoded the way glab sends it: client-go's url.Values.Encode,
    # sorted keys, ',' as %2C.
    GLAB_ISSUE_LIST = ("/api/v4/projects/team%2Fbackend/issues?in=title%2Cdescription"
                       "&order_by=created_at&page=1&per_page=30&sort=desc&state=opened")

    def test_glab_default_issue_list_allowed(self):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", self.GLAB_ISSUE_LIST)
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("param", [
        "search=login+fails+on+%2Fapi",
        "labels=bug%2Cpriority%3A%3Ahigh%2Cneeds+review",
        "not%5Blabels%5D=wontfix",
        "milestone=Release+2.0",
        "milestone=None",
        "confidential=true",
        "issue_type=incident",
        "iteration_id=42",
        "assignee_id=17",
        "assignee_id=None",
        "assignee_id=Any",
        "not%5Bassignee_id%5D=17",
        "author_id=17",
        "not%5Bauthor_id%5D=17",
        "created_after=2026-10-01T00%3A00%3A00Z",
        "created_before=2026-10-01T00%3A00%3A00%2B02%3A00",
        "updated_after=2026-10-01T00%3A00%3A00.123Z",
        "updated_before=2026-10-01T00%3A00%3A00Z",
    ])
    def test_glab_issue_list_filters_allowed(self, param):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", f"{self.GLAB_ISSUE_LIST}&{param}")
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("param", [
        "scope=all",                                # not a glab issue list flag
        "iids%5B%5D=a",
        "order_by=id%3B",
        "sort=random",
        "in=title%2Cnotes",
        "assignee_id=someone",
        "created_after=yesterday",
        "search=" + "a" * 256,                      # over the length bound
        "search=%00",                               # outside the character class
        "labels=" + "%2C".join(["l"] * 21),         # over 20 labels
    ])
    def test_glab_issue_list_bad_params_denied(self, param):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", f"{self.GLAB_ISSUE_LIST}&{param}")
        assert isinstance(result, registries.Violation)

    def test_glab_mr_lookup_by_source_branch_allowed(self):
        scope = {"projects": ["team/backend"]}
        path = ("/api/v4/projects/team%2Fbackend/merge_requests"
                "?per_page=30&source_branch=feature%2Fgovulncheck-update-go")
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    def test_glab_mr_lookup_bad_source_branch_denied(self):
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend/merge_requests?source_branch=a%3Bb"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    GLAB_MR_LIST = ("/api/v4/projects/team%2Fbackend/merge_requests"
                    "?page=1&per_page=30&state=opened")

    @pytest.mark.parametrize("param", [
        "source_branch=feature%2Fx",
        "target_branch=main",
        "order_by=merged_at",
        "sort=asc",
        "search=fix+login+on+%2Fapi",
        "milestone=Release+2.0",
        "environment=production",
        "labels=bug%2Cpriority%3A%3Ahigh",
        "not%5Blabels%5D=wontfix",
        "wip=yes",
        "scope=assigned_to_me",
        "author_id=17",
        "assignee_id=Any",
        "reviewer_id=17",
        "created_after=2026-10-01T00%3A00%3A00Z",
        "deployed_before=2026-10-01T00%3A00%3A00%2B02%3A00",
    ])
    def test_glab_mr_list_filters_allowed(self, param):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", f"{self.GLAB_MR_LIST}&{param}")
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("param", [
        "scope=all",
        "author_username=someone",
        "order_by=id",
        "wip=maybe",
        "assignee_id=None",
        "search=" + "a" * 101,                      # over the length bound
        "environment=" + "a" * 101,
        "labels=" + "a" * 65,
        "labels=" + "%2C".join(["l"] * 11),         # over 10 labels
        "source_branch=a%3Bb",
    ])
    def test_glab_mr_list_bad_params_denied(self, param):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", f"{self.GLAB_MR_LIST}&{param}")
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("path", [
        "/merge_requests/7?include_diverged_commits_count=true"
        "&include_rebase_in_progress=true&render_html=true",
        "/merge_requests/7/approval_state",
        "/merge_requests/7/pipelines",
        "/merge_requests/7/pipelines?page=2&per_page=20",
        "/merge_requests/7/discussions?page=1&per_page=30&sort=asc",
        "/merge_requests/7/raw_diffs",
        "/merge_requests/7/diffs",
        "/merge_requests/7/diffs?page=2&per_page=20&unidiff=true",
        "/merge_requests/7/commits",
        "/merge_requests/7/commits?page=2&per_page=100",
        "/merge_requests/7/versions",
        "/merge_requests/7/versions?page=1&per_page=20",
        "/merge_requests/7/versions/123",
        "/merge_requests/7/versions/123?unidiff=true",
    ])
    def test_glab_mr_view_allowed(self, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", f"/api/v4/projects/team%2Fbackend{path}")
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("path", [
        "/merge_requests/7?render_html=yes",
        "/merge_requests/7/approval_state?x=1",
        "/merge_requests/7/pipelines?ref=main",
        "/merge_requests/7/discussions?sort=random",
        "/merge_requests/7/raw_diffs?unidiff=true",
        "/merge_requests/7/diffs?unidiff=maybe",
        "/merge_requests/7/diffs?access_raw_diffs=true",
        "/merge_requests/abc/raw_diffs",
        "/merge_requests/7/commits?ref_name=main",
        "/merge_requests/7/commits/abc123",
        "/merge_requests/7/versions?unidiff=true",
        "/merge_requests/7/versions/abc",
        "/merge_requests/7/versions/123/diffs",
    ])
    def test_glab_mr_view_bad_params_denied(self, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", f"/api/v4/projects/team%2Fbackend{path}")
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("path", [
        "/api/v4/projects/other%2Fproject/merge_requests/7/raw_diffs",
        "/api/v4/projects/other%2Fproject/merge_requests/7/diffs",
        "/api/v4/projects/other%2Fproject/merge_requests/7/commits",
        "/api/v4/projects/other%2Fproject/merge_requests/7/versions/123",
    ])
    def test_mr_diffs_out_of_scope_denied(self, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    # Encoded the way glab ci sends them (client-go, sorted keys).
    @pytest.mark.parametrize("path", [
        "/pipelines?page=1",
        "/pipelines?order_by=id&page=1&per_page=50&ref=feature%2Fx&scope=branches"
        "&sha=0123abcd&sort=desc&source=merge_request_event&status=failed"
        "&updated_after=2026-10-01T00%3A00%3A00Z&username=some.user&yaml_errors=true",
        "/pipelines?name=Nightly+build&page=1",
        "/pipelines/latest?ref=main",
        "/pipelines/123",
        "/pipelines/123/jobs?per_page=500",
        "/pipelines/123/jobs?page=2&per_page=100&scope%5B%5D=failed",
        "/pipelines/123/bridges?page=1&per_page=500",
        "/pipeline_schedules",
        "/pipeline_schedules?page=1&per_page=30",
        "/pipeline_schedules?scope=active",
        "/pipeline_schedules/9/pipelines?per_page=50",
        "/pipeline_schedules/9/pipelines?page=2&per_page=20&sort=desc&status=failed",
        "/ci/lint",
        "/ci/lint?dry_run=true&ref=main&include_jobs=true",
        "/ci/lint?content_ref=feature%2Fx&dry_run=true&dry_run_ref=main",
        "/jobs/456",
        "/jobs/456/trace",
        "/jobs/artifacts/feature/x/download?job=build+linux",
        "/repository/commits/0123abcd/statuses?all=true",
    ])
    def test_glab_ci_reads_allowed(self, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", f"/api/v4/projects/team%2Fbackend{path}")
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("method,path", [
        ("GET", "/pipelines/123/variables"),        # may carry trigger-time secrets
        ("GET", "/variables"),
        ("GET", "/pipelines?status=bogus"),
        ("GET", "/pipelines?name=" + "a" * 101),
        ("GET", "/pipelines/latest?ref=a%3Bb"),
        ("GET", "/pipeline_schedules/9"),           # includes schedule variables
        ("GET", "/pipeline_schedules?scope=all"),
        ("GET", "/pipeline_schedules/9/pipelines?status=bogus"),
        ("GET", "/pipeline_schedules/9/variables/KEY"),
        ("POST", "/pipeline_schedules"),            # glab schedule create
        ("POST", "/pipeline_schedules/9/play"),     # glab schedule run
        ("DELETE", "/pipeline_schedules/9"),
        ("GET", "/ci/lint?dry_run=yes"),
        ("GET", "/ci/lint?ref=a%3Bb"),
        ("GET", "/ci/lint?content=x"),              # only POST takes content
        ("GET", "/jobs/456/artifacts?file_type=dotenv"),   # exported variables
        ("POST", "/pipeline"),                      # glab ci run
        ("POST", "/pipelines/123/retry"),
        ("POST", "/pipelines/123/cancel"),
        ("DELETE", "/pipelines/123"),
        ("POST", "/jobs/456/play"),
        ("POST", "/jobs/456/retry"),
        ("POST", "/jobs/456/cancel"),
        ("POST", "/trigger/pipeline"),
    ])
    def test_glab_ci_writes_and_secrets_denied(self, method, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {"write": True}, method,
                              f"/api/v4/projects/team%2Fbackend{path}")
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("flags,allowed", [({}, False), ({"write": True}, True)])
    def test_glab_ci_lint_needs_write(self, flags, allowed):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, flags, "POST",
                              "/api/v4/projects/team%2Fbackend/ci/lint", body_len=10,
                              content_type="application/json")
        assert isinstance(result, registries.Allowed if allowed else registries.Violation)

    @pytest.mark.parametrize("path,allowed", [
        ("/api/v4/projects/team%2Fbackend/languages", True),
        ("/api/v4/projects/team%2Fbackend/languages?x=1", False),
        ("/api/v4/projects/other%2Fproj/languages", False),
    ])
    def test_project_languages(self, path, allowed):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed if allowed else registries.Violation)

    def test_issue_notes_list_allowed(self):
        # glab issue view --comments
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend/issues/7/notes?page=2&per_page=20&sort=asc"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    def test_issue_notes_post_still_needs_write(self):
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend/issues/7/notes"
        result = _gitlab_eval(scope, {}, "POST", path, body_len=10,
                              content_type="application/json")
        assert isinstance(result, registries.Violation)

    def test_project_labels_list_allowed(self):
        # glab label list; the issue create label picker sends per_page only
        scope = {"projects": ["team/backend"]}
        base = "/api/v4/projects/team%2Fbackend/labels"
        for query in ("?page=1&per_page=30&with_counts=true", "?per_page=100", ""):
            result = _gitlab_eval(scope, {}, "GET", base + query)
            assert isinstance(result, registries.Allowed), query

    @pytest.mark.parametrize("method,path", [
        ("GET", "/api/v4/projects/team%2Fbackend/labels?search=x"),
        ("GET", "/api/v4/projects/other%2Fproject/labels?with_counts=true"),
        ("POST", "/api/v4/projects/team%2Fbackend/labels"),
    ])
    def test_project_labels_other_shapes_denied(self, method, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, method, path)
        assert isinstance(result, registries.Violation)

    def test_milestone_lookup_by_title_allowed(self):
        # --milestone <title> on glab issue create/update
        scope = {"projects": ["team/backend"]}
        path = ("/api/v4/projects/team%2Fbackend/milestones"
                "?include_parent_milestones=true&per_page=30&title=Release+2.0")
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    @pytest.mark.parametrize("path", [
        "/api/v4/projects/team%2Fbackend/milestones?search=" + "a" * 101,
        "/api/v4/projects/team%2Fbackend/milestones/abc",
        "/api/v4/projects/other%2Fproject/milestones?title=Release+2.0",
    ])
    def test_milestone_lookup_other_shapes_denied(self, path):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    def test_project_fetch_with_glab_create_flags_allowed(self):
        # glab issue create fetches the project before posting anything.
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend?license=true&with_custom_attributes=true"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    def test_project_fetch_other_query_denied(self):
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend?license=yes"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    def test_write_gates_post_to_issues(self):
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend/issues"
        without_write = _gitlab_eval(scope, {}, "POST", path, body_len=10,
                                      content_type="application/json")
        with_write = _gitlab_eval(scope, {"write": True}, "POST", path, body_len=10,
                                   content_type="application/json")
        assert isinstance(without_write, registries.Violation)
        assert isinstance(with_write, registries.Allowed)

    @pytest.mark.parametrize("action,body_len", [
        ("subscribe", 0),
        ("unsubscribe", 0),
        ("time_estimate", 20),
        ("add_spent_time", 20),
        ("reset_time_estimate", 0),
        ("reset_spent_time", 0),
    ])
    def test_write_gates_issue_subscription_and_time_tracking(self, action, body_len):
        scope = {"projects": ["team/backend"]}
        path = f"/api/v4/projects/team%2Fbackend/issues/7/{action}"
        content_type = "application/json" if body_len else None
        without_write = _gitlab_eval(scope, {}, "POST", path, body_len=body_len,
                                     content_type=content_type)
        with_write = _gitlab_eval(scope, {"write": True}, "POST", path, body_len=body_len,
                                  content_type=content_type)
        assert isinstance(without_write, registries.Violation)
        assert isinstance(with_write, registries.Allowed)

    @pytest.mark.parametrize("action", ["subscribe", "reset_spent_time"])
    def test_bodyless_issue_actions_reject_a_body(self, action):
        scope = {"projects": ["team/backend"]}
        path = f"/api/v4/projects/team%2Fbackend/issues/7/{action}"
        result = _gitlab_eval(scope, {"write": True}, "POST", path, body_len=20,
                              content_type="application/json")
        assert isinstance(result, registries.Violation)

    # Every write route of the table, by whether it takes a JSON body.
    _GL_WRITES = [(m, p) for m, p in GITLAB_MUST_ALLOW if m not in ("GET", "HEAD")]
    _GL_BODYLESS_WRITES = {
        ("POST", "/issues/7/subscribe"),
        ("POST", "/merge_requests/7/subscribe"),
        ("POST", "/merge_requests/7/unsubscribe"),
        ("POST", "/merge_requests/7/reset_time_estimate"),
        ("POST", "/merge_requests/7/reset_spent_time"),
        ("POST", "/issues/7/todo"),
        ("POST", "/merge_requests/7/todo"),
        ("PUT", "/merge_requests/7/draft_notes/9/publish"),
    }
    # Writes that take a multipart file instead of JSON.
    _GL_UPLOAD_WRITES = {("POST", "/uploads")}

    @pytest.mark.parametrize("method,path", _GL_WRITES)
    def test_writes_need_the_write_flag(self, method, path):
        body_len = 0 if (method, path) in self._GL_BODYLESS_WRITES else 20
        content_type = ("multipart/form-data; boundary=x"
                        if (method, path) in self._GL_UPLOAD_WRITES
                        else "application/json")
        result = _gitlab_eval(_GL_TABLE_SCOPE, {}, method, _gl_table_path(path),
                              body_len=body_len, content_type=content_type)
        assert isinstance(result, registries.Violation)

    @pytest.mark.parametrize("method,path", sorted(_GL_UPLOAD_WRITES))
    def test_upload_bodies_are_multipart_and_capped(self, method, path):
        full = _gl_table_path(path)
        ok = _gitlab_eval(_GL_TABLE_SCOPE, {"write": True}, method, full,
                          body_len=10 * 1024 * 1024,
                          content_type="multipart/form-data; boundary=----x")
        assert isinstance(ok, registries.Allowed), ok
        for body_len, content_type in [
            (10 * 1024 * 1024 + 1, "multipart/form-data; boundary=x"),
            (20, "application/json"),
            (20, "application/octet-stream"),
            (20, None),
        ]:
            result = _gitlab_eval(_GL_TABLE_SCOPE, {"write": True}, method, full,
                                  body_len=body_len, content_type=content_type)
            assert isinstance(result, registries.Violation), (body_len, content_type)

    @pytest.mark.parametrize("method,path", _GL_WRITES)
    def test_write_bodies_are_json_and_capped(self, method, path):
        if (method, path) in self._GL_UPLOAD_WRITES:
            pytest.skip("multipart; see test_upload_bodies_are_multipart_and_capped")
        full = _gl_table_path(path)
        if (method, path) in self._GL_BODYLESS_WRITES:
            result = _gitlab_eval(_GL_TABLE_SCOPE, {"write": True}, method, full,
                                  body_len=2, content_type="application/json")
            assert isinstance(result, registries.Violation)
            return
        ok = _gitlab_eval(_GL_TABLE_SCOPE, {"write": True}, method, full,
                          body_len=65_536, content_type="application/json; charset=utf-8")
        assert isinstance(ok, registries.Allowed), ok
        for body_len, content_type in [
            (65_537, "application/json"),
            (20, "application/x-www-form-urlencoded"),
            (20, "multipart/form-data; boundary=x"),
            (20, "text/plain"),
            (20, None),
        ]:
            result = _gitlab_eval(_GL_TABLE_SCOPE, {"write": True}, method, full,
                                  body_len=body_len, content_type=content_type)
            assert isinstance(result, registries.Violation), (body_len, content_type)

    def test_group_work_item_comments_need_groups_scope(self):
        path = f"{_GL_GROUP}/-/work_items/7/notes"
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(scope, {"write": True}, "POST", path, body_len=20,
                              content_type="application/json")
        assert isinstance(result, registries.Violation)

    def test_authorization_header_present_for_credential(self):
        # gitlab's credential header is PRIVATE-TOKEN, not Authorization --
        # it must survive AllowlistAddon's header scrubbing the same way.
        preset = services.SERVICE_PRESETS["gitlab"]
        escaped = preset.build_scope({"projects": ["team/backend"]})
        host = "gitlab.example.com"
        rules_no_write = registries.compile_host_rules(
            preset.scope_template(escaped, {}, host)[host], source="gitlab"
        )
        rules_write = registries.compile_host_rules(
            preset.scope_template(escaped, {"write": True}, host)[host], source="gitlab"
        )
        assert "private-token" in rules_no_write.request_headers
        assert "private-token" in rules_write.request_headers
        assert "content-type" in rules_write.request_headers
        assert "content-type" not in rules_no_write.request_headers


# ── GitLab path percent-encoding hardening ────────────────────────────────────
#
# GL_PATH used to be a character class with a free '%' member, so any %XX
# sequence (not just the %2[fF] encoded separator GitLab's API actually
# needs) rode through as an ordinary path character. GL_PATH now spells the
# encoded separator out as an explicit `%2[fF]` alternative instead, so a
# free-floating '%' can no longer smuggle an overlong/invalid UTF-8 encoding
# of '.' (e.g. %C0%AE) past evaluate()'s literal '%2e' traversal check.

class TestGitLabPercentEncodingHardening:
    def test_overlong_utf8_dot_in_file_path_denied(self):
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend/repository/files/dir%C0%AEfile.py?ref=main"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    def test_bare_ordinary_percent_encoding_denied(self):
        # %41 is a perfectly ordinary encoding of 'A' -- this proves '%' is
        # no longer a free character in the path class, not merely that
        # malformed encodings are caught.
        scope = {"projects": ["team/backend"]}
        path = "/api/v4/projects/team%2Fbackend/repository/files/%41.py?ref=main"
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Violation)

    def test_encoded_separator_case_variants_still_allowed(self):
        scope = {"projects": ["team/backend"]}
        lower = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/team%2fbackend")
        upper = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/team%2Fbackend")
        assert isinstance(lower, registries.Allowed)
        assert isinstance(upper, registries.Allowed)

    def test_nested_subgroup_project_path_still_allowed(self):
        scope = {"projects": ["team/sub/backend"]}
        result = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/team%2Fsub%2Fbackend")
        assert isinstance(result, registries.Allowed)

    def test_group_scoped_path_still_allowed(self):
        scope = {"groups": ["team/sandbox"]}
        result = _gitlab_eval(scope, {}, "GET", "/api/v4/projects/team%2Fsandbox%2Fproj")
        assert isinstance(result, registries.Allowed)

    def test_deepest_legal_nesting_still_allowed(self):
        # ScopeParam("projects", ...){1,10}) allows up to 11 segments total.
        segs = [f"seg{i}" for i in range(11)]
        scope = {"projects": ["/".join(segs)]}
        path = "/api/v4/projects/" + "%2F".join(segs)
        result = _gitlab_eval(scope, {}, "GET", path)
        assert isinstance(result, registries.Allowed)

    def test_boundary_prefix_injection_still_denied(self):
        scope = {"groups": ["team/sandbox"]}
        result = _gitlab_eval(
            scope, {}, "GET", "/api/v4/projects/team%2Fsandbox-evil%2Fproj"
        )
        assert isinstance(result, registries.Violation)

    def test_over_deep_path_still_denied(self):
        scope = {"projects": ["team/backend"]}
        result = _gitlab_eval(
            scope, {}, "GET", "/api/v4/projects/team%2Fbackend%2Fextra"
        )
        assert isinstance(result, registries.Violation)
