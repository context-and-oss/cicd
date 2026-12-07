"""Adapt pinned workflow rules inside the scan container, never vendor them."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

SOURCE_PATH = "yaml/github-actions/security/gha-curl-pipe-shell.yaml"
SOURCE_ID = "gha-curl-pipe-shell"
RULE_ID = "cicd.yaml.github-actions.security.gha-curl-pipe-shell"
MESSAGE = (
    "Network-delivered bytes become executable input in this workflow. "
    "Separate retrieval from execution, and check the downloaded bytes against "
    "a trusted digest or signature before launching an interpreter."
)
# First-party compatibility matcher: command boundary, downloader, optional
# continued arguments, pipe and interpreter. Keep the established scope rather
# than claiming this is a full shell parser.
SHELL_REGEX = r"(?ms).*(?:^|[\n;])\s*(?:curl|wget)\b[^\n;|]*(?:\\\n[^\n;|]*)*\|\s*(?:bash|sh|python3?|ruby|perl)\b.*"
MODIFIED_NOTICE = (
    "Modified by cicd: the Bash metavariable matcher is replaced with a "
    "parser-safe regex; the finding identity and explanation are changed. "
    "The upstream rule remains under its own licence, not Apache-2.0."
)


MUTABLE_TAG_PATH = "yaml/github-actions/security/github-actions-mutable-action-tag.yaml"
MUTABLE_TAG_SHA256 = "62388a265c3474244b68158523916164660719185c3c50129665ab2a548f0d33"
# Recognize only literal path components, with no ref, traversal or expression.
PATH_COMPONENT = r"[A-Za-z0-9._-]*[A-Za-z0-9_-][A-Za-z0-9._-]*"
SELF_ACTION_REGEX = rf"\A\$/(?:{PATH_COMPONENT}/)*{PATH_COMPONENT}\z"
MUTABLE_TAG_NOTICE = (
    "Modified by cicd: the mutable-ref matcher recognizes literal same-repository "
    "$/ action paths; the upstream rule remains under its own licence, not Apache-2.0."
)


def adapt_mutable_tag(raw):
    # The digest binds the matcher position and every upstream selector to the
    # reviewed source. A pin bump with a changed rule requires another review.
    if hashlib.sha256(raw.encode("utf-8")).hexdigest() != MUTABLE_TAG_SHA256:
        raise ValueError("unexpected pinned mutable-action-tag rule")
    document = read_document(raw)
    matcher = document["rules"][0]["patterns"][2]["metavariable-pattern"]
    matcher["patterns"].append({"pattern-not-regex": SELF_ACTION_REGEX})
    return document


def adapt(document):
    if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
        raise ValueError("upstream document must contain a rules array")
    rules = document["rules"]
    if len(rules) != 1 or not isinstance(rules[0], dict):
        raise ValueError("expected exactly one upstream workflow rule")
    rule = copy.deepcopy(rules[0])
    if rule.get("id") != SOURCE_ID or rule.get("languages") != ["yaml"]:
        raise ValueError("unexpected upstream rule identity or language")
    if rule.get("severity") != "ERROR" or not isinstance(rule.get("metadata"), dict):
        raise ValueError("unexpected upstream severity or metadata")
    patterns = rule.get("patterns")
    if not isinstance(patterns, list) or len(patterns) < 2:
        raise ValueError("upstream structural patterns are missing")
    candidates = []
    for index, pattern in enumerate(patterns):
        if not isinstance(pattern, dict):
            raise ValueError("invalid upstream pattern entry")
        if "metavariable-pattern" in pattern:
            node = pattern["metavariable-pattern"]
            if (set(pattern) != {"metavariable-pattern"}
                    or not isinstance(node, dict)
                    or node.get("language") != "bash"
                    or node.get("metavariable") != "$SHELL"
                    or not isinstance(node.get("patterns"), list)
                    or not node["patterns"]):
                raise ValueError("unexpected upstream metavariable matcher")
            candidates.append(index)
    if len(candidates) != 1:
        raise ValueError("expected exactly one Bash metavariable matcher")
    patterns[candidates[0]] = {
        "metavariable-regex": {"metavariable": "$SHELL", "regex": SHELL_REGEX}
    }
    rule["id"] = RULE_ID
    rule["message"] = MESSAGE
    return {"rules": [rule]}


def read_document(raw):
    # JSON is a YAML subset and keeps synthetic host-side unit fixtures free
    # of a new dependency. The PyYAML wheel opengrep.go pins and verifies
    # parses the real upstream YAML; import failure is a non-run, never a fallback.
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        import yaml
        return yaml.safe_load(raw)


def generate(upstream, output, mutable_tag=False):
    # A failed regeneration must never leave a formerly valid config usable.
    output.unlink(missing_ok=True)
    source_path = MUTABLE_TAG_PATH if mutable_tag else SOURCE_PATH
    raw = (upstream / source_path).read_bytes().decode("utf-8")
    licence = (upstream / "LICENSE").read_text(encoding="utf-8")
    if "Semgrep Rules License v1.0" not in licence:
        raise ValueError("pinned upstream licence must be reviewed")
    notice_path = upstream / "NOTICE"
    notice = notice_path.read_text(encoding="utf-8") if notice_path.exists() else ""
    adapted = adapt_mutable_tag(raw) if mutable_tag else adapt(read_document(raw))
    # Retain the COMPLETE original text, including inline comments and notices,
    # in the runtime copy. Parsing/dumping alone would silently drop comments.
    sections = [MUTABLE_TAG_NOTICE if mutable_tag else MODIFIED_NOTICE, "Upstream LICENSE:\n" + licence]
    if notice:
        sections.append("Upstream NOTICE:\n" + notice)
    sections.append("Unmodified upstream source (retained for notices):\n" + raw)
    header = "\n".join("# " + line for part in sections for line in part.splitlines())
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(header + "\n" + json.dumps(adapted, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--mutable-action-tag", action="store_true")
    args = parser.parse_args()
    try:
        generate(args.upstream, args.output, args.mutable_action_tag)
    except Exception:
        # Neither malformed config text nor exception messages need to escape
        # into the scan evidence. Source/adapter failure must fail closed.
        print("workflow rule adaptation failed: pinned source, notices or matcher contract unavailable", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
