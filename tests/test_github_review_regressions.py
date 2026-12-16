"""Benign policy and listener invariants for the selected GitHub review findings."""

import io
import threading
import unittest
from unittest.mock import Mock, patch

from common import door
from gate import github_transport
from gate.server import serve
from tests import test_github_policy as policy
from tests.test_github_policy import API, MACHINE, ORG, REST, SCOPED, document, request
from gate.verbs import Reject

class ReviewedPolicy(unittest.TestCase):
    setUp = policy.GitHubPolicyTests.setUp
    build = policy.GitHubPolicyTests.build
    assert_tier = policy.GitHubPolicyTests.assert_tier

    def test_fork_sync_requires_touch_and_operator_identity(self):
        for base in (REST, API + "/repositories/94"):
            with self.subTest(base=base):
                target = base + "/merge-upstream"
                up = self.build(request("POST", target, body=b'{"branch":"main"}'), machine=MACHINE)
                self.assertEqual(up.path, target)
                self.assert_tier("github-pr-merge", "touch")

    def test_queue_removal_requires_touch(self):
        for name in ("dequeuePullRequest", "removePullRequestFromMergeQueue"):
            with self.subTest(name=name):
                up = self.build(document('mutation { ' + name +
                                         '(input:{pullRequestId:"PR_1"}) { clientMutationId } }'),
                                machine=MACHINE)
                self.assertEqual(up.path, API + "/graphql")
                self.assert_tier("github-pr-merge", "touch")

    def test_dispatch_and_fork_run_approval_are_operator_actions(self):
        for suffix in ("/dispatches", "/actions/runs/1/approve"):
            with self.subTest(suffix=suffix):
                target = REST + suffix
                self.assertEqual(self.build(request("POST", target), machine=MACHINE).path, target)
                self.assert_tier("github-write", "window")

    def test_scoped_direct_pr_lookup_is_not_author_filtered(self):
        for selection in ('pullRequest(number:1) { title }',
                          '...Rows', 'renamed: pullRequest(number:1) @skip(if:true) { id }'):
            query = ('{ repository(owner:"' + ORG + '", name:"widget", followRenames:false) { ' +
                     selection + ' } }')
            if selection == '...Rows':
                query += ' fragment Rows on Repository { pullRequest(number:1) { title } }'
            with self.subTest(selection=selection), self.assertRaises(Reject):
                self.build(document(query), "scoped", SCOPED)

    def test_scoped_reviews_require_an_allowed_author_and_no_unfiltered_threads(self):
        base = ('{ search(query:"org:' + ORG + ' author:example-dev",type:ISSUE) '
                '{ nodes { ... on PullRequest { SELECTION } } } }')
        for selection in ('reviews(first:1) { nodes { body } }',
                          'reviews(author:"other") { nodes { body } }',
                          'reviewThreads(first:1) { nodes { id } }'):
            with self.subTest(selection=selection), self.assertRaises(Reject):
                self.build(document(base.replace('SELECTION', selection)), "scoped", SCOPED)
        selection = 'reviews(author:"example-dev",first:1) { nodes { body author { login } } }'
        self.build(document(base.replace('SELECTION', selection)), "scoped", SCOPED)
        self.assert_tier("github-read", "free")

    def test_machine_mutation_results_are_identity_only(self):
        for selection in ('issue { title }', '...Result',
                          'issue { id repository { name } }'):
            query = 'mutation { createIssue(input:{repositoryId:"R_1",title:"hello"}) { ' + selection + ' } }'
            if selection == '...Result':
                query += ' fragment Result on CreateIssuePayload { issue { title } }'
            with self.subTest(selection=selection):
                self.assertEqual(self.build(document(query), machine=MACHINE,
                                            resolve=lambda _: {"R_1": ORG}).path, API + "/graphql")
        query = ('mutation { createIssue(input:{repositoryId:"R_1",title:"hello"}) '
                 '{ clientMutationId issue { id __typename } } }')
        self.assertEqual(self.build(document(query), machine=MACHINE,
                                    resolve=lambda _: {"R_1": ORG}).path, "/github-machine/api/graphql")


class ReviewedTransport(unittest.TestCase):
    def test_reads_consult_configured_approval_and_accept_free(self):
        with patch.object(door, "park", return_value={"verdict": "run", "tier": "free"}) as park:
            github_transport.approve("github-read", "free", "digest", ["read"])
            park.assert_called_once_with("github", ["github-read"], "digest", ["read"])

    def test_tightened_read_row_requires_window_or_consumes_touch(self):
        waiting = {"verdict": "park", "tier": "window", "request": "request", "link": "local"}
        with patch.object(door, "park", return_value=waiting), self.assertRaises(Reject):
            github_transport.approve("github-read", "free", "digest", ["read"])
        with patch.object(door, "park", return_value={"verdict": "run", "tier": "window"}) as park:
            github_transport.approve("github-read", "free", "digest", ["read"])
            park.assert_called_once()
        with patch.object(door, "park", return_value={**waiting, "tier": "touch"}), \
                patch.object(door, "status", return_value={"state": "granted"}), \
                patch.object(door, "use") as use:
            github_transport.approve("github-read", "free", "digest", ["read"])
            use.assert_called_once_with("request", "digest")
        with patch.object(door, "park", side_effect=door.ParkUnavailable), self.assertRaises(Reject):
            github_transport.approve("github-read", "free", "digest", ["read"])

    def test_uid_lookup_accepts_live_half_closed_clients_not_dead_entries(self):
        conn = Mock()
        conn.getpeername.return_value = ("127.0.0.1", 30001)
        conn.getsockname.return_value = ("127.0.0.1", 30002)
        from common.peer import _proc_addr
        client, server = _proc_addr("127.0.0.1", 30001), _proc_addr("127.0.0.1", 30002)
        for state, inode, allowed in (("01", "1", True), ("04", "1", True), ("05", "1", True),
                                      ("06", "0", False), ("08", "1", False)):
            table = f"header\n0: {client} {server} {state} 0 0 0 20001 0 {inode}\n"
            with self.subTest(state=state), patch("builtins.open", return_value=io.StringIO(table)):
                if allowed:
                    self.assertEqual(github_transport.git_peer_uid(conn), 20001)
                else:
                    with self.assertRaises(OSError):
                        github_transport.git_peer_uid(conn)

    def test_optional_git_bind_failure_keeps_primary_listeners(self):
        stop = threading.Event()
        stop.set()
        main, gh, git = Mock(), Mock(), Mock()
        git.bind.side_effect = OSError("test port unavailable")
        gate = Mock()
        with patch("gate.server.socket.socket", side_effect=[main, gh, git]), \
                patch("gate.server.selectors.DefaultSelector") as selector, \
                patch("gate.server.os.unlink"), patch("gate.server.os.chmod"):
            selector.return_value.__enter__.return_value.get_map.return_value = {}
            serve(gate, "primary", stop, gh_socket="gh", git_address=("127.0.0.1", 30002))
        main.listen.assert_called_once()
        gh.listen.assert_called_once()
        git.close.assert_called_once()
        gate.log.event.assert_called_once()


if __name__ == "__main__":
    unittest.main()
