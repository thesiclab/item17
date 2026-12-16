"""Classify authenticated GitHub API and Smart HTTP requests before choosing a credential."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from enum import IntEnum
from urllib.parse import unquote

from common import door, paths
from common.httpmini import Request
from gate import github_graphql as gql
from gate.verbs import Reject, Upstream, check_path

API = "/github/api"
GIT = "/github/git"
MACHINE_API = "/github-machine/api"
MACHINE_GIT = "/github-machine/git"

_OWNER = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}"
_REPO = r"[A-Za-z0-9._-]{1,100}"
_REPO_RE = re.compile(_REPO)
_REST_REPO = re.compile(rf"/repos/({_OWNER})/({_REPO})(/.*)?", re.ASCII | re.IGNORECASE)
_REST_BY_ID = re.compile(r"/repositories/[0-9]{1,20}(/.*)?", re.ASCII | re.IGNORECASE)
_REF_PATH = re.compile(rf"{API}/repos/{_OWNER}/{_REPO}/git/refs/", re.ASCII | re.IGNORECASE)
_ENCODED_SLASH = re.compile(r"%2f", re.IGNORECASE)
_BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()+,=@/-]*")
_WRITES = frozenset(("POST", "PUT", "PATCH", "DELETE"))

_UPLOAD = "git-upload-pack"
_RECEIVE = "git-receive-pack"
_SMART_HTTP = re.compile(rf"/({_OWNER})/({_REPO}?)(?:\.git)?/(info/refs|{_UPLOAD}|{_RECEIVE})")
_DISCOVERY = {f"service={service}": service for service in (_UPLOAD, _RECEIVE)}

_PR_MERGE = re.compile(r"/pulls/[0-9]+/merge")
_PR_REVIEW = re.compile(r"/pulls/[0-9]+/reviews(?:/[0-9]+/events)?")
_OTHER_OWNER_WRITE = re.compile(r"/(?:forks|generate|pulls/[0-9]+/update-branch)")
_OPERATOR_ACTIONS = re.compile(
    r"/(?:dispatches|actions/(?:workflows/[^/]{1,255}/dispatches|"
    r"runs/[0-9]+/(?:approve|rerun|rerun-failed-jobs|pending_deployments)|jobs/[0-9]+/rerun))"
)
_RELEASE_READ = re.compile(
    r"/(?:releases/(?:latest|assets/[1-9][0-9]*)|git/(?:ref/tags/r-[0-9a-f]{7}|tags/[0-9a-f]{40})"
    r"|compare/[0-9a-f]{40}\.\.\.main)"
)

_REQUEST_HEADERS = ("accept", "content-type", "if-modified-since", "if-none-match", "range", "user-agent")
_RESPONSE_HEADERS = ("content-type", "link", "etag", "last-modified", "retry-after", "x-github-request-id",
                     "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "content-disposition")

_QUERY_ROOTS = frozenset("""
    repository repositoryOwner viewer node nodes search user organization rateLimit resource license licenses
    codeOfConduct codesOfConduct marketplaceListing marketplaceListings securityAdvisory securityAdvisories
    securityVulnerabilities enterprise enterpriseAdministratorInvitation topic sponsorables dependencyGraphManifests
    __schema __type __typename
""".split())
_MERGE_ROOTS = frozenset("""
    mergePullRequest enablePullRequestAutoMerge enqueuePullRequest addPullRequestToMergeQueue addToMergeQueue
    dequeuePullRequest removePullRequestFromMergeQueue
""".split())
_REVIEW_TARGETS = {"addPullRequestReview": ("pullRequestId",),
                   "submitPullRequestReview": ("pullRequestId", "pullRequestReviewId")}
_MACHINE_TARGETS = {
    "createIssue": "repositoryId", "createPullRequest": "repositoryId", "addComment": "subjectId",
    "updateIssueComment": "id", "deleteIssueComment": "id", "updateIssue": "id", "closeIssue": "issueId",
    "reopenIssue": "issueId", "updatePullRequest": "pullRequestId", "closePullRequest": "pullRequestId",
    "reopenPullRequest": "pullRequestId", "markPullRequestReadyForReview": "pullRequestId",
    "convertPullRequestToDraft": "pullRequestId", "requestReviews": "pullRequestId",
    "addLabelsToLabelable": "labelableId", "removeLabelsFromLabelable": "labelableId",
    "addAssigneesToAssignable": "assignableId", "removeAssigneesFromAssignable": "assignableId",
    "addReaction": "subjectId", "removeReaction": "subjectId",
}
_WINDOW_ROOTS = frozenset((*_MACHINE_TARGETS, *_REVIEW_TARGETS, *"""
    transferIssue lockLockable unlockLockable createLabel updateLabel deleteLabel updatePullRequestBranch
    updatePullRequestReview deletePullRequestReview dismissPullRequestReview addPullRequestReviewComment
    updatePullRequestReviewComment deletePullRequestReviewComment addPullRequestReviewThread
    addPullRequestReviewThreadReply resolveReviewThread unresolveReviewThread disablePullRequestAutoMerge
    createRef updateRef deleteRef createCommitOnBranch
    createRepository updateRepository archiveRepository unarchiveRepository createRelease updateRelease deleteRelease
    createDiscussion updateDiscussion closeDiscussion reopenDiscussion deleteDiscussion addDiscussionComment
    updateDiscussionComment deleteDiscussionComment createProjectV2 addProjectV2ItemById
    updateProjectV2ItemFieldValue deleteProjectV2Item enablePullRequestAutoDeleteHeadRef
    disablePullRequestAutoDeleteHeadRef subscribeToIssue unsubscribeFromIssue updateSubscription
    updateNotificationRestriction markDiscussionCommentAsAnswer unmarkDiscussionCommentAsAnswer addStar
    removeStar pinIssue unpinIssue addPullRequestToProjectV2
""".split()))

# Scoped reads stay within author-filtered search results or repository git objects. PR lookup
# by number and review threads have no author filter, so cannot be authorized by this grant.
_EDGES = {
    "search": {"nodes": "result", "edges": "resultEdge", "pageInfo": "leaf"},
    "resultEdge": {"node": "result"},
    "result": {"repository": "leaf", "author": "leaf", "labels": "labels", "commits": "commits",
               "reviews": "reviews"},
    "repository": {"object": "gitObject"},
    "gitObject": {"checkSuites": "suites"},
    "suites": {"nodes": "suite", "pageInfo": "leaf"},
    "labels": {"nodes": "leaf", "pageInfo": "leaf"},
    "reviews": {"nodes": "review", "pageInfo": "leaf"},
    "review": {"author": "leaf", "commit": "leaf"},
    "commits": {"nodes": "pullCommit", "pageInfo": "leaf"},
    "pullCommit": {"commit": "commit"},
    "commit": {"statusCheckRollup": "rollup"},
    "rollup": {"contexts": "checks"},
    "checks": {"nodes": "check", "pageInfo": "leaf"},
    "check": {"checkSuite": "suite"},
    "suite": {"workflowRun": "run"},
    "run": {"workflow": "leaf"},
}
_SCALARS = frozenset("""
    id name nameWithOwner number title body bodyText url permalink resourcePath state isDraft merged mergedAt
    createdAt updatedAt closedAt publishedAt authorAssociation totalCount issueCount endCursor startCursor
    hasNextPage hasPreviousPage login oid status conclusion context targetUrl detailsUrl headRefName baseRefName
    headRefOid baseRefOid mergeStateStatus reviewDecision closed path additions deletions changeType message
    messageHeadline committedDate isPrivate __typename cursor mergeable isResolved submittedAt startedAt completedAt
""".split())
_SEARCH_OWNER = re.compile(rf"({_OWNER})(?:/({_REPO}))?")
_SEARCH_FILTERS = frozenset("is type draft state sort updated closed created merged review".split())
_SEARCH_VALUE = re.compile(r"[a-z0-9_.<>+=-]+(?::[0-9]{2}){0,2}z?")
_JSON_CONTENT_TYPE = re.compile(r'application/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?',
                                re.ASCII | re.IGNORECASE)
_GRAPHQL_BODY_LIMIT = 1 << 20
_NODE_ID = re.compile(r"[A-Za-z0-9_=-]{1,100}")
_OWNER_RE = re.compile(_OWNER)
_NODE_QUERY = """
query($ids: [ID!]!) {
  nodes(ids: $ids) {
    __typename
    ... on Repository { owner { login } }
    ... on RepositoryNode { repository { owner { login } } }
  }
}
"""


class _Tier(IntEnum):
    FREE = 0
    WINDOW = 1
    TOUCH = 2

    @property
    def row(self):
        return ("github-read", "github-write", "github-pr-merge")[self]


def decode_ref_slashes(req: Request) -> Request:
    """Support gh's encoded ref separator without decoding slashes in route/repository names."""
    path = req.path
    prefix = _REF_PATH.match(path)
    if prefix and _ENCODED_SLASH.search(path, prefix.end()):
        ref = _ENCODED_SLASH.sub("/", path[prefix.end():])
        return replace(req, target=path[:prefix.end()] + ref + req.target[len(path):])
    return req


def _path(req, prefix):
    raw = req.path[len(prefix):]
    query = req.query
    if _BAD_ESCAPE.search(raw) or (query and (not query.isascii() or _BAD_ESCAPE.search(query) or
                                             "#" in query or any(not "!" <= c <= "~" for c in query))):
        raise Reject(400, "github: malformed target")
    path = unquote(raw)
    if not _PATH.fullmatch(path):
        raise Reject(400, "github: noncanonical path")
    check_path(path)
    return path


def _names(grant, key):
    return {value.lower() for value in grant.get(key, ())}


def _git(req, path, profile, grant, owner, encoding):
    match = _SMART_HTTP.fullmatch(path)
    if not match:
        raise Reject(404, "github.git: Smart HTTP endpoint required")
    account, repo, endpoint = match.groups()
    if repo in (".", ".."):
        raise Reject(400, "github.git: invalid repository")
    if endpoint == "info/refs":
        service = _DISCOVERY.get(req.query)
        if req.method != "GET" or req.body or encoding is not None or service is None:
            raise Reject(400, "github.git: invalid discovery request")
    else:
        service = endpoint
        if (req.method != "POST" or req.query or not req.body or
                req.header("content-type") != f"application/x-{service}-request"):
            raise Reject(400, "github.git: invalid RPC request")
        if encoding is not None and encoding.lower() not in ("identity", "gzip"):
            raise Reject(400, "github.git: unsupported RPC encoding")
    if service == _RECEIVE:
        if profile != "operator":
            raise Reject(403, "github.git: receive-pack requires an operator")
        return _Tier.WINDOW, account.lower() == owner, f"{account}/{repo}", "Git receive-pack"
    if profile == "scoped" and ("git" not in grant.get("lanes", ()) or
                                f"{account.lower()}/{repo.lower()}" not in _names(grant, "repos")):
        raise Reject(403, "github.git: repository not in grant")
    return _Tier.FREE, False, f"{account}/{repo}", "Git upload-pack"


def _rest(req, path, profile, grant, owner, guarded):
    method = req.method
    if method not in _WRITES and method not in ("GET", "HEAD"):
        raise Reject(403, "github.api: method not classified")
    if method in ("GET", "HEAD") and req.body:
        raise Reject(403, "github.api: read requests must not contain a body")
    # Canonicalize trailing slashes for matching and forwarding, and compare endpoint names case-insensitively.
    named = _REST_REPO.fullmatch(path)
    by_id = _REST_BY_ID.fullmatch(path) if not named else None
    account, repository, suffix = named.groups() if named else (None, None, by_id[1] if by_id else None)
    endpoint = (suffix or "").lower()
    repo = f"{account}/{repository}" if account else None
    if method == "GET" or (method == "HEAD" and profile == "operator"):
        if profile == "scoped":
            if "api" not in grant.get("lanes", ()) or not repo or repo.lower() not in _names(grant, "repos"):
                raise Reject(403, "github.api: repository not in grant")
            if "release" in grant.get("calls", ()) and not _RELEASE_READ.fullmatch(endpoint):
                raise Reject(403, "github.api: endpoint not in release grant")
        return _Tier.FREE, False, repo, "REST read"
    if profile != "operator":
        raise Reject(403, "github.api: method requires an operator")
    if named or by_id:
        if method == "PUT" and _PR_MERGE.fullmatch(endpoint):
            return _Tier.TOUCH, False, repo, "pull request merge"
        if method == "POST":
            if endpoint in ("/merges", "/merge-upstream"):
                return _Tier.TOUCH, False, repo, "branch merge"
            if endpoint == "/transfer":
                return _Tier.TOUCH, False, repo, "repository transfer"
            if _PR_REVIEW.fullmatch(endpoint) and (by_id or account.lower() in guarded):
                return _Tier.TOUCH, False, repo, "pull request review"
    # Workflow execution and deployment decisions act as the operator, as do writes to forks/destinations.
    machine = bool(named and account.lower() == owner and not _OTHER_OWNER_WRITE.fullmatch(endpoint)
                   and not _OPERATOR_ACTIONS.fullmatch(endpoint))
    return _Tier.WINDOW, machine, repo, "REST write"


def _reject_constant(text):
    raise ValueError("non-JSON constant")


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _load_json(body):
    return json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_reject_constant)


def node_query(ids) -> bytes:
    """Make the internal, credential-local ownership lookup for a batch of node IDs."""
    return json.dumps({"query": _NODE_QUERY, "variables": {"ids": list(ids)}}, separators=(",", ":")).encode()


def node_owners(ids, body: bytes) -> dict:
    """Index the lookup by requested ID; missing or untrustworthy results have no owner."""
    result = dict.fromkeys(ids)
    if len(body) > _GRAPHQL_BODY_LIMIT:
        return result
    try:
        data = _load_json(body)
        if data.get("errors"):
            return result
        nodes = data["data"]["nodes"]
    except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return result
    if not isinstance(nodes, list) or len(nodes) != len(result):
        return result
    for node_id, node in zip(result, nodes):
        if not isinstance(node, dict):
            continue
        # The lookup selects a top-level owner only for Repository, and a nested owner for RepositoryNode.
        holder = node.get("repository") if "repository" in node else node
        if "repository" not in node and node.get("__typename", "Repository") != "Repository":
            continue
        owner = holder.get("owner") if isinstance(holder, dict) else None
        login = owner.get("login") if isinstance(owner, dict) else None
        if isinstance(login, str) and _OWNER_RE.fullmatch(login):
            result[node_id] = login.lower()
    return result


def _value(value, variables):
    return variables.get(value.name) if isinstance(value, gql.Variable) else value


def _argument(field, name, variables):
    return _value(field.arguments.get(name), variables)


def _target_nodes(field, keys, variables):
    value = _argument(field, "input", variables)
    if not isinstance(value, dict):
        return ()
    found = []
    for key in keys:
        if key in value:
            node = _value(value[key], variables)
            if not isinstance(node, str) or not _NODE_ID.fullmatch(node):
                return ()
            found.append(node)
    return tuple(found)


def _search_allowed(query, orgs, authors):
    if not isinstance(query, str) or not query.isascii():
        return False
    has_owner = has_author = False
    for term in query.lower().split(" "):
        key, _, value = term.partition(":")
        if key in ("org", "user", "repo"):
            match = _SEARCH_OWNER.fullmatch(value)
            if (has_owner or not match or bool(match[2]) != (key == "repo") or match[1] not in orgs
                    or match[2] in (".", "..")):
                return False
            has_owner = True
        elif key == "author":
            if has_author or value not in authors:
                return False
            has_author = True
        elif key == "reviewed-by":
            if value not in authors:
                return False
        elif key not in _SEARCH_FILTERS or not _SEARCH_VALUE.fullmatch(value):
            return False
    return has_owner and has_author


def _project(expansion, selections, kind, authors, variables):
    for field in expansion.fields(selections):
        if field.name == "reviews":
            author = _argument(field, "author", variables)
            if not isinstance(author, str) or author.lower() not in authors:
                raise gql.GraphQLError("review author not in grant")
        child = _EDGES.get(kind, {}).get(field.name)
        if child and field.selections:
            _project(expansion, field.selections, child, authors, variables)
        elif field.name not in _SCALARS or field.selections or field.arguments:
            raise gql.GraphQLError("projection not in grant")


def _scoped_query(roots, expansion, variables, grant):
    if "graphql" not in grant.get("lanes", ()) or "release" in grant.get("calls", ()):
        raise gql.GraphQLError("query lane not in grant")
    orgs, authors = _names(grant, "orgs"), _names(grant, "authors")
    for field in roots:
        if field.name == "search":
            type_ = _argument(field, "type", variables)
            if type_ not in ("ISSUE", gql.EnumValue("ISSUE")) or not _search_allowed(
                    _argument(field, "query", variables), orgs, authors):
                raise gql.GraphQLError("search type, owner or author not in grant")
        elif field.name == "repository":
            account = _argument(field, "owner", variables)
            repo = _argument(field, "name", variables)
            if (not isinstance(account, str) or account.lower() not in orgs or not isinstance(repo, str)
                    or not _REPO_RE.fullmatch(repo) or repo in (".", "..")):
                raise gql.GraphQLError("repository not in grant")
            if _argument(field, "followRenames", variables) is not False:
                raise gql.GraphQLError("following repository renames is not in grant")
        else:
            raise gql.GraphQLError("root field not in grant")
        _project(expansion, field.selections, field.name, authors, variables)


def _machine_projection(roots, expansion):
    """Machine writes may return identifiers, never turn into credentialed data reads."""
    for root in roots:
        for field in expansion.fields(root.selections):
            if field.arguments:
                return False
            if not field.selections:
                if field.name not in ("clientMutationId", "__typename"):
                    return False
            elif (field.name not in ("issue", "pullRequest", "comment", "reaction", "labelable", "assignable")
                  or any(child.name not in ("id", "__typename") or child.arguments or child.selections
                         for child in expansion.fields(field.selections))):
                return False
    return True


def _mutation(roots, variables, owner, guarded, resolve):
    names = {field.name for field in roots}
    if names - (_WINDOW_ROOTS | _MERGE_ROOTS):
        raise gql.GraphQLError("mutation field not classified")
    if names & _MERGE_ROOTS:
        return _Tier.TOUCH, False, None, "GraphQL pull request merge or queue"
    reviews = guarded and not names.isdisjoint(_REVIEW_TARGETS)
    machine = owner is not None and names <= _MACHINE_TARGETS.keys()
    if not (reviews or machine):
        return _Tier.WINDOW, False, None, "GraphQL mutation"
    targets = []
    for field in roots:
        if reviews:
            if field.name not in _REVIEW_TARGETS:
                continue
            keys = _REVIEW_TARGETS[field.name]
        else:
            keys = (_MACHINE_TARGETS[field.name],)
        nodes = _target_nodes(field, keys, variables)
        if not nodes:
            return (_Tier.TOUCH, False, None, "GraphQL pull request review") if reviews else (
                _Tier.WINDOW, False, None, "GraphQL mutation")
        targets.extend(nodes)
    ids = list(dict.fromkeys(targets))
    owners = resolve(ids) if resolve is not None and len(ids) <= 100 else {}
    if reviews:
        if any(not owners.get(node) or owners[node].lower() in guarded for node in ids):
            return _Tier.TOUCH, False, None, "GraphQL pull request review"
    elif all(owners.get(node, "") and owners[node].lower() == owner for node in ids):
        return _Tier.WINDOW, True, None, "GraphQL mutation"
    return _Tier.WINDOW, False, None, "GraphQL mutation"


def _graphql(req, profile, grant, owner, guarded, resolve):
    if (req.method != "POST" or req.query or
            not _JSON_CONTENT_TYPE.fullmatch(req.header("content-type") or "")):
        raise Reject(403, "github.graphql: unclassified request shape")
    if len(req.body) > _GRAPHQL_BODY_LIMIT:
        raise Reject(413, "github.graphql: request too large")
    try:
        body = _load_json(req.body)
        if not isinstance(body, dict) or body.keys() - {"query", "variables", "operationName"}:
            raise gql.GraphQLError("expected one GraphQL request object")
        variables = body.get("variables")
        if variables is None:
            variables = {}
        if not isinstance(variables, dict):
            raise gql.GraphQLError("variables must be an object")
        document = gql.parse(body.get("query"))
        if body.get("operationName") not in (None, document.name):
            raise gql.GraphQLError("operationName does not match the document")
        expansion = gql.Expansion(document.fragments)
        roots = tuple(expansion.fields(document.selections))
        if document.kind == "mutation":
            if profile != "operator":
                raise gql.GraphQLError("mutation requires an operator")
            machine_owner = owner if _machine_projection(roots, expansion) else None
            return _mutation(roots, variables, machine_owner, guarded, resolve)
        if profile == "scoped":
            _scoped_query(roots, expansion, variables, grant)
        elif any(field.name not in _QUERY_ROOTS for field in roots):
            raise gql.GraphQLError("query field not classified")
        return _Tier.FREE, False, None, "GraphQL query"
    except (ValueError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, gql.GraphQLError) else "invalid GraphQL document"
        raise Reject(403, f"github.graphql: {reason}") from None


def _free_only(row, tier, digest, summary):
    if tier != "free":
        raise Reject(423, f"{row}: approval unavailable")


def build(req, uid, subject, profile, grant, *, machine=None, resolve=None, guarded_owners=(),
          approve=_free_only) -> Upstream:
    """Build the canonical upstream request. approve(row, tier, digest, summary) must raise to deny it."""
    if profile not in ("operator", "crew", "scoped"):
        raise Reject(403, "github: no identity profile")
    owner = machine.owner.lower() if machine is not None and profile == "operator" else None
    guarded = {name.lower() for name in guarded_owners} if profile == "operator" else set()
    if owner:
        guarded.add(owner)
    check_path(req.path)
    git = req.path.startswith(GIT + "/")
    encoding = req.header("content-encoding")
    if git:
        prefix = GIT
        path = _path(req, prefix)
        tier, use_machine, repo, action = _git(req, path, profile, grant, owner, encoding)
        if use_machine:
            prefix = MACHINE_GIT
            path = f"/{owner}/" + path.split("/", 2)[2]
    elif req.path.startswith(API + "/"):
        prefix = API
        if encoding is not None:
            raise Reject(403, "github.api: content encoding not classified")
        path = _path(req, prefix).rstrip("/") or "/"
        if path.lower() == "/graphql":
            path = "/graphql"
            tier, use_machine, repo, action = _graphql(req, profile, grant, owner, guarded, resolve)
        else:
            tier, use_machine, repo, action = _rest(req, path, profile, grant, owner, guarded)
        if use_machine:
            prefix = MACHINE_API
            if repo:
                path = f"/repos/{owner}/" + path.split("/", 3)[3]
    else:
        raise Reject(404, "github: use the API or Git lane")

    native_header = "git-protocol" if git else "x-github-api-version"
    headers = [(key, value) for key in (*_REQUEST_HEADERS, native_header) if (value := req.header(key)) is not None]
    if not any(key == "user-agent" for key, _ in headers):
        headers.append(("user-agent", f"{paths.PREFIX}-gate"))
    if encoding is not None:
        headers.append(("content-encoding", encoding))
    target = prefix + path
    if req.query:
        target += "?" + req.query
    digest = door.args_sha256("github", tier.row, {
        "uid": uid, "subject": subject, "method": req.method, "target": target,
        "headers": dict(headers), "body_sha256": hashlib.sha256(req.body).hexdigest(),
    })
    summary = [f"GitHub {action}", f"{req.method} {repo or 'GitHub API'}", f"Request SHA-256: {digest}"]
    approve(tier.row, tier.name.lower(), digest, summary)
    return Upstream("github", req.method, target, headers, req.body,
                    response_cap=512 << 20, response_headers=_RESPONSE_HEADERS)
