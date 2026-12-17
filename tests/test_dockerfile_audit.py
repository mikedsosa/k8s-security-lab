from k8slab.dockerfile_audit import audit_dockerfile

DIGEST = "@sha256:" + "b" * 64


def ids(path):
    return {f.rule_id for f in audit_dockerfile(path)}


def write(tmp_path, text):
    p = tmp_path / "Dockerfile"
    p.write_text(text)
    return p


def test_insecure_dockerfile_triggers_all_rules(root):
    assert ids(root / "containers" / "insecure" / "Dockerfile") == {"KSL-050", "KSL-051", "KSL-052", "KSL-053"}


def test_hardened_dockerfile_is_clean(root):
    assert audit_dockerfile(root / "containers" / "hardened" / "Dockerfile") == []


def test_user_must_be_set_in_final_stage(tmp_path):
    p = write(tmp_path, f"FROM img{DIGEST} AS b\nUSER 1000\nFROM img{DIGEST}\nCOPY --from=b /a /a\n")
    assert ids(p) == {"KSL-050"}


def test_user_root_flagged(tmp_path):
    assert ids(write(tmp_path, f"FROM img{DIGEST}\nUSER root\n")) == {"KSL-050"}


def test_stage_alias_and_scratch_not_flagged_as_unpinned(tmp_path):
    p = write(tmp_path, f"FROM img{DIGEST} AS base\nFROM base\nFROM scratch\nUSER 65532\n")
    assert ids(p) == set()


def test_tag_only_is_unpinned(tmp_path):
    assert "KSL-051" in ids(write(tmp_path, "FROM python:3.13-slim\nUSER 1000\n"))


def test_line_continuation_and_env_secret(tmp_path):
    p = write(tmp_path, f"FROM img{DIGEST}\nENV APP_MODE=prod \\\n    DB_PASSWORD=x\nUSER 1000\n")
    assert ids(p) == {"KSL-053"}


def test_copy_is_fine_add_url_is_not(tmp_path):
    p = write(tmp_path, f"FROM img{DIGEST}\nCOPY a /a\nADD https://example.com/x.tgz /x\nUSER 1000\n")
    assert ids(p) == {"KSL-052"}
