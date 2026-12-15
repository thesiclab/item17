import gzip
import json
import unittest
from types import SimpleNamespace

from common.httpmini import Request
from gate import github
from gate.verbs import Reject


API = "/github/api"
GIT = "/github/git"
ORG = "fixture-org"
REPO = f"{ORG}/widget"
REST = f"{API}/repos/{REPO}"
MACHINE = SimpleNamespace(owner=ORG)
RELEASE = {"lanes": ["api"], "repos": [REPO], "calls": ["release"]}
SCOPED = {"lanes": ["graphql"], "orgs": [ORG], "authors": ["example-dev"]}


def request(method, path, headers=(), body=b""):
    return Request(method, path, "HTTP/1.1", list(headers), body)


def document(query, *, variables=None, name=None):
    return request("POST", f"{API}/graphql", [("content-type", "application/json; charset=utf-8")],
                   json.dumps({"query": query, "variables": variables, "operationName": name}).encode())


class GitHubPolicyTests(unittest.TestCase):
    def setUp(self):
        self.approvals = []

    def build(self, req, profile="operator", grant=None, *, uid=30001, subject="uid:example", **options):
        return github.build(req, uid, subject, profile, grant or {},
                            approve=lambda *args: self.approvals.append(args), **options)

    def assert_tier(self, row, tier):
        self.assertEqual(self.approvals[-1][:2], (row, tier))

    def test_crew_reads_but_does_not_write(self):
        req = request("GET", f"{REST}/pulls?state=open", [("if-none-match", '"old"'), ("range", "bytes=1-"),
                       ("x-github-api-version", "2022-11-28"), ("authorization", "bogus"), ("cookie", "hidden"),
                       ("x-http-method-override", "PATCH"), ("git-protocol", "version=2")])
        up = self.build(req, "crew", machine=MACHINE)
        self.assertEqual(up.path, req.target)
        self.assertEqual(dict(up.headers)["if-none-match"], '"old"')
        self.assertEqual(dict(up.headers)["x-github-api-version"], "2022-11-28")
        self.assertFalse(dict(up.headers).keys() & {"authorization", "cookie", "x-http-method-override", "git-protocol"})
        self.assertIn("link", up.response_headers)
        self.assertNotIn("location", up.response_headers)
        self.assert_tier("github-read", "free")
        for method in ("HEAD", "POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method), self.assertRaises(Reject):
                self.build(request(method, f"{REST}/issues"), "crew")

    def test_scope_release_paths_do_not_expand_to_general_repo_api(self):
        sha = "f" * 40
        for suffix in ("/releases/latest", "/releases/assets/23", "/git/ref/tags/r-a12b345", f"/git/tags/{sha}",
                       f"/compare/{sha}...main"):
            with self.subTest(suffix=suffix):
                up = self.build(request("GET", REST + suffix), "scoped", RELEASE)
                self.assertEqual(up.path, REST + suffix)
                self.assert_tier("github-read", "free")
        for url in (REST, REST + "/releases", REST + "/releases/assets/0", REST + "/git/ref/tags/r-notsha",
                    REST + f"/compare/{sha}...other", f"{API}/repos/{ORG}/other/releases/latest",
                    f"{API}/repositories/101/releases/latest"):
            with self.subTest(url=url), self.assertRaises(Reject):
                self.build(request("GET", url), "scoped", RELEASE)
        with self.assertRaises(Reject):
            self.build(document("{ viewer { login } }"), "scoped", RELEASE)

    def test_rest_ref_decodes_only_the_ref_name(self):
        req = request("DELETE", f"{REST}/git/refs/heads%2Ffeature%2fbranch?text=%2F")
        path = f"{REST}/git/refs/heads/feature/branch?text=%2F"
        self.assertEqual(self.build(github.decode_ref_slashes(req)).path, path)
        for target in (f"{REST}%2fissues", f"{REST}/git/refs%2Fheads/topic", f"{REST}/../widget/issues",
                       f"{REST}/issues%252f1", f"{REST}/issues%2e", f"{REST}/issues;anything",
                       f"{REST}/issues?after=%2", "/github-machine/api/user"):
            with self.subTest(target=target), self.assertRaises(Reject):
                self.build(github.decode_ref_slashes(request("GET", target)))
        for req in (request("GET", REST, body=b"hello"), request("OPTIONS", REST),
                    request("POST", REST + "/issues", [("content-encoding", "gzip")], b"encoded")):
            with self.subTest(req=req), self.assertRaises(Reject):
                self.build(req)

    def test_smart_http_checks_lane_service_body_and_encoding(self):
        base = f"{GIT}/{REPO}.git"
        get = request("GET", base + "/info/refs?service=git-upload-pack", [("git-protocol", "version=2")])
        grant = {"lanes": ["git"], "repos": [REPO.upper()]}
        up = self.build(get, "scoped", grant)
        self.assertEqual(up.path, get.target)
        self.assertEqual(dict(up.headers)["git-protocol"], "version=2")
        self.assert_tier("github-read", "free")
        for path, method, body, encoding in (
                ("/info/refs?service=git-upload-pack&x=1", "GET", b"", None),
                ("/info/refs?service=git-upload-pack", "GET", b"message", None),
                ("/info/refs?service=git-upload-pack", "GET", b"", "gzip"),
                ("/git-upload-pack?x=1", "POST", b"0000", None),
                ("/git-upload-pack", "POST", b"", None),
                ("/git-upload-pack", "POST", b"0000", "deflate"),
                ("/git-upload-pack", "GET", b"", None),
                ("/git-upload-pack/", "POST", b"0000", None),
                ("/HEAD", "GET", b"", None)):
            headers = [("content-type", "application/x-git-upload-pack-request")]
            if encoding:
                headers.append(("content-encoding", encoding))
            with self.subTest(path=path, method=method, body=body, encoding=encoding), self.assertRaises(Reject):
                self.build(request(method, base + path, headers, body))
        with self.assertRaises(Reject):
            self.build(request("POST", base + "/git-upload-pack", [("content-type", "text/plain")], b"0000"))
        with self.assertRaises(Reject):
            self.build(request("GET", f"{GIT}/{ORG}/other.git/info/refs?service=git-upload-pack"), "scoped", grant)

    def test_machine_routes_git_push_discovery_and_rpc_not_fetch(self):
        base = f"{GIT}/{ORG.upper()}/widget.git"
        for endpoint, method, headers, body in (
                ("/info/refs?service=git-receive-pack", "GET", (), b""),
                ("/git-receive-pack", "POST", [("content-type", "application/x-git-receive-pack-request"),
                                             ("content-encoding", "gzip")], gzip.compress(b"0000", mtime=0))):
            req = request(method, base + endpoint, headers, body)
            with self.subTest(endpoint=endpoint):
                up = self.build(req, machine=MACHINE)
                self.assertEqual(up.path, f"/github-machine/git/{REPO}.git" + endpoint)
                self.assertEqual(up.body, body)
                if method == "POST":
                    self.assertEqual(dict(up.headers)["content-encoding"], "gzip")
                self.assert_tier("github-write", "window")
            for profile in ("crew", "scoped"):
                with self.subTest(profile=profile), self.assertRaises(Reject):
                    self.build(req, profile, {"lanes": ["git"], "repos": [REPO]}, machine=MACHINE)
        req = request("GET", base + "/info/refs?service=git-upload-pack")
        self.assertEqual(self.build(req, machine=MACHINE).path, req.target)

    def test_machine_routes_regular_org_rest_writes_but_not_exceptions(self):
        org_path = f"{API}/repos/{ORG.upper()}/widget"
        up = self.build(request("POST", org_path + "/issues", body=b'{"title":"hello"}'), machine=MACHINE)
        self.assertEqual(up.path, f"/github-machine/api/repos/{REPO}/issues")
        self.assert_tier("github-write", "window")
        for suffix in ("/forks", "/generate", "/pulls/1/update-branch", "/actions/runs/1/rerun",
                       "/actions/workflows/publish.yml/dispatches", "/actions/runs/1/pending_deployments"):
            with self.subTest(suffix=suffix):
                up = self.build(request("POST", REST + suffix), machine=MACHINE)
                self.assertEqual(up.path, REST + suffix)
                self.assert_tier("github-write", "window")
        other = f"{API}/repos/other/widget/issues"
        self.assertEqual(self.build(request("POST", other), machine=MACHINE).path, other)

    def test_rest_merge_transfer_and_guarded_reviews_require_touch(self):
        by_id = f"{API}/repositories/94"
        for method, path in (("PUT", REST + "/pulls/2/merge"), ("POST", REST + "/merges"),
                             ("POST", REST + "/transfer"), ("POST", REST + "/pulls/2/reviews"),
                             ("POST", REST + "/pulls/2/reviews/5/events"), ("PUT", by_id + "/pulls/2/merge"),
                             ("POST", by_id + "/transfer"), ("POST", by_id + "/merges"),
                             ("POST", by_id + "/pulls/2/reviews/5/events")):
            with self.subTest(method=method, path=path):
                up = self.build(request(method, path), machine=MACHINE)
                self.assertEqual(up.path, path)
                self.assert_tier("github-pr-merge", "touch")
        review = request("POST", REST + "/pulls/1/reviews")
        self.build(review, guarded_owners=(ORG.upper(),))
        self.assert_tier("github-pr-merge", "touch")
        self.build(review)
        self.assert_tier("github-write", "window")

    def test_scoped_graphql_search_and_repository_projections(self):
        query = '''query Rows($filter: String!, $kind: SearchType!) {
          list: search(query: $filter, type: $kind, first: 2) {
            edges { node { ...Result } }
          }
        }
        fragment Result on PullRequest { title author { login } repository { nameWithOwner } }
        '''
        params = {"filter": f"is:pr org:{ORG.upper()} author:example-dev merged:>=2026-09-10T03:00:00Z",
                  "kind": "ISSUE"}
        req = document(query, variables=params, name="Rows")
        self.assertEqual(self.build(req, "scoped", SCOPED).body, req.body)
        self.assert_tier("github-read", "free")
        repository = f'{{ repository(owner:"{ORG}", name:"widget", followRenames:false) {{ object(expression:"main") {{ oid }} }} }}'
        self.build(document(repository), "scoped", SCOPED)
        for filter_ in (f"org:{ORG}", f"org:{ORG} author:unknown", "org:other author:example-dev",
                        f"org:{ORG} org:other author:example-dev", f"org:{ORG} author:example-dev arbitrary",
                        f"org:{ORG}\tauthor:example-dev", f"org:{ORG} author:example-dev reviewed-by:other"):
            with self.subTest(filter_=filter_), self.assertRaises(Reject):
                self.build(document(query, variables={**params, "filter": filter_}), "scoped", SCOPED)
        for hidden in ("headRepository { nameWithOwner }", "label: timelineItems { totalCount }", "author { repositories { totalCount } }"):
            with self.subTest(hidden=hidden), self.assertRaises(Reject):
                self.build(document(query.replace("title author { login }", hidden), variables=params), "scoped", SCOPED)
        for text in (repository.replace(", followRenames:false", ""), repository.replace("false", "true"),
                     repository.replace(ORG, "other"), "{ viewer { login } }"):
            with self.subTest(text=text), self.assertRaises(Reject):
                self.build(document(text), "scoped", SCOPED)

    def test_graphql_rejects_ambiguous_documents_and_protocol_shapes(self):
        bogus = (
            document("query A { viewer { login } } query B { viewer { login } }", name="A"),
            document("query Named { viewer { login } }", name="Different"),
            document("subscription { viewer { login } }"),
            document("{ viewer { ...unknown } }"),
            document("{ viewer { ...A } } fragment A on User { ...A }"),
            document("{ viewer { login } } fragment A on User { login } fragment A on User { login }"),
            document("{ alias: newProviderRoot { id } }"),
            document("mutation { createIssue(input: { repositoryId: \"A\", repositoryId: \"B\" }) { issue { id } } }"),
            document("{ viewer " * 42 + "{ login }" + " }" * 42),
            document("#" + "x" * 65_536 + "\n{ viewer { login } }"),
            request("POST", API + "/graphql", [("content-type", "application/json")],
                    b'{"query":"{viewer { login }}","query":"mutation { closeIssue { clientMutationId }}"}'),
            request("POST", API + "/graphql?operationName=Query", [("content-type", "application/json")],
                    b'{"query":"{viewer { login }}"}'),
            request("POST", API + "/graphql", [("content-type", "text/plain")], b'{"query":"{viewer{login}}"}'),
        )
        fragments = ["fragment F0 on Query { viewer { login } }"]
        fragments += [f"fragment F{n} on Query {{ ...F{n-1} ...F{n-1} }}" for n in range(1, 15)]
        bogus += (document("{ ...F14 } " + " ".join(fragments)),)
        for index, req in enumerate(bogus):
            with self.subTest(index=index), self.assertRaises(Reject):
                self.build(req)
        self.assertEqual(self.approvals, [])

    def test_graphql_mutation_uses_all_root_fields_even_aliases_fragments_and_directives(self):
        query = '''mutation Mixed($input: CreateIssueInput!) {
          usual: createIssue(input:$input) { issue { id } }
          ...More
        }
        fragment More on Mutation {
          apparentlyRead: mergePullRequest(input:{pullRequestId:"PR_1"}) @skip(if:true) { pullRequest { id } }
        }
        '''
        req = document(query, variables={"input": {"repositoryId": "R_1", "title": "hello"}})
        for profile in ("crew", "scoped"):
            with self.subTest(profile=profile), self.assertRaises(Reject):
                self.build(req, profile, SCOPED)
        self.assertEqual(self.build(req, machine=MACHINE, resolve=lambda _: {"R_1": ORG}).path, API + "/graphql")
        self.assert_tier("github-pr-merge", "touch")

    def test_graphql_machine_requires_all_mutation_targets_in_org(self):
        query = '''mutation Batch($input: CreateIssueInput!) {
          one: createIssue(input:$input) { issue { id } }
          ... on Mutation { two: closeIssue(input:{issueId:"I_2"}) { issue { id } } }
        }
        '''
        req = document(query, variables={"input": {"repositoryId": "R_1", "title": "hello"}})
        seen = []

        def resolve(ids):
            seen.extend(ids)
            return {node: ORG for node in ids}

        self.assertEqual(self.build(req, machine=MACHINE, resolve=resolve).path, "/github-machine/api/graphql")
        self.assertCountEqual(seen, ["R_1", "I_2"])
        self.assert_tier("github-write", "window")
        for owners in ({"R_1": ORG}, {"R_1": ORG, "I_2": "other"}):
            self.assertEqual(self.build(req, machine=MACHINE, resolve=lambda _: owners).path, API + "/graphql")
            self.assert_tier("github-write", "window")
        update_branch = document('mutation { updatePullRequestBranch(input:{pullRequestId:"PR_1"}) { clientMutationId } }')
        self.assertEqual(self.build(update_branch, machine=MACHINE, resolve=lambda _: {"PR_1": ORG}).path,
                         API + "/graphql")

    def test_graphql_review_missing_owner_is_conservative(self):
        review = document('mutation { approve: submitPullRequestReview(input:{pullRequestReviewId:"PRR_1", '
                          'event:APPROVE}) { clientMutationId } }')
        for owners, tier in (({}, ("github-pr-merge", "touch")),
                             ({"PRR_1": ORG}, ("github-pr-merge", "touch")),
                             ({"PRR_1": "elsewhere"}, ("github-write", "window"))):
            with self.subTest(owners=owners):
                self.assertEqual(self.build(review, machine=MACHINE, resolve=lambda _: owners).path, API + "/graphql")
                self.assert_tier(*tier)

    def test_node_lookup_returns_only_valid_owner_logins(self):
        ids = ["R_1", "I_2", "gone", "invalid"]
        lookup = json.loads(github.node_query(ids))
        self.assertEqual(lookup["variables"], {"ids": ids})
        fixture = {"data": {"nodes": [
            {"__typename": "Repository", "owner": {"login": ORG.upper()}},
            {"__typename": "Issue", "repository": {"owner": {"login": "Widgets-Inc"}}},
            None, {"__typename": "Repository", "owner": {"login": "some/owner"}},
        ]}}
        self.assertEqual(github.node_owners(ids, json.dumps(fixture).encode()),
                         {"R_1": ORG, "I_2": "widgets-inc", "gone": None, "invalid": None})
        for broken in (b'garbage', b'{"data":{"nodes":[]}}', json.dumps({**fixture, "errors": [{}]}).encode()):
            self.assertEqual(github.node_owners(ids, broken), dict.fromkeys(ids))

    def test_approval_binds_caller_forwarded_target_body_and_headers(self):
        path = REST + "/issues"
        body = b'{"title":"message-not-for-card"}'
        original = request("POST", path + "?opaque=not-for-card", [("accept", "application/json")], body)
        self.build(original)
        _, _, digest, summary = self.approvals[-1]
        self.assertIn(REPO, " ".join(summary))
        self.assertNotIn("not-for-card", " ".join(summary))
        for req, options in ((original, {"uid": 30002}), (original, {"subject": "uid:other"}),
                             (original, {"machine": MACHINE}), (request("PATCH", original.target, original.headers, body), {}),
                             (request("POST", path, original.headers, body), {}),
                             (request("POST", original.target, original.headers, body + b"\n"), {}),
                             (request("POST", original.target, [("accept", "text/plain")], body), {})):
            self.build(req, **options)
            self.assertNotEqual(self.approvals[-1][2], digest)
        with self.assertRaises(Reject) as failure:
            github.build(original, 30001, "uid:example", "operator", {})
        self.assertEqual(failure.exception.status, 423)
