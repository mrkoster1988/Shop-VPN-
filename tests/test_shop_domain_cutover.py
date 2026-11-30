"""Guarded host cutover generates Caddy and dotenv changes without secrets or network."""
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "shop_domain_cutover.sh"
MARKER = 'python3 - "$CADDY" "$SHOP/.env" "$BACKUP" <<' + "'PY'\n"

CADDY = """pushok.shop {
    @shop path /shop /shop/*
    handle @shop {
        reverse_proxy pushok-shop:8000
    }
    handle {
        reverse_proxy mtproxy-pushok-api-1:8000
    }
}
ads.pushok.shop {
    reverse_proxy mtproxy-pushok-api-1:8000
}
auth.pushok.shop {
    reverse_proxy pushok-id-api-1:8088
}
shop.pushok.shop {
    @legacy path /shop /shop/*
    handle @legacy {
        reverse_proxy pushok-shop:8000
    }
    handle {
        rewrite * /shop{uri}
        reverse_proxy pushok-shop:8000
    }
}
"""


def render(tmp_path, *, config=CADDY, env="PUBLIC_URL=https://pushok.shop/shop\n"):
    text = SCRIPT.read_text()
    script = text.split(MARKER, 1)[1].split("\nPY\n", 1)[0]
    caddy = tmp_path / "Caddyfile"
    dotenv = tmp_path / ".env"
    caddy.write_text(config)
    dotenv.write_text(env)
    return subprocess.run(
        [sys.executable, "-", str(caddy), str(dotenv), str(tmp_path)],
        input=script, text=True, capture_output=True,
    )


def test_shell_syntax_and_required_gates():
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)
    text = SCRIPT.read_text()
    for guard in (
        "systemctl is-active --quiet",
        "git -C \"$SHOP\" merge --ff-only origin/main",
        "docker image inspect \"$CANDIDATE\"",
        "pushok_shop_data",
        "caddy validate",
        "--no-deps --no-build --force-recreate",
        "trap rollback EXIT",
        "uri strip_prefix /shop",
    ):
        assert guard in text
    assert "down -v" not in text
    assert "docker system prune" not in text


def test_transforms_only_shop_blocks_and_preserves_legacy_api(tmp_path):
    result = render(tmp_path, env=(
        "PUBLIC_URL=https://pushok.shop/shop\n"
        'TERMS_TEXT="Редакция от 27 ноября 2026 года\nТекст в два ряда"\n'
    ))
    assert result.returncode == 0, result.stderr
    caddy = (tmp_path / "Caddyfile.new").read_text()
    dotenv = (tmp_path / "shop.env.new").read_text()
    assert "uri strip_prefix /shop" in caddy
    assert "rewrite * /shop{uri}" not in caddy
    assert "reverse_proxy pushok-shop:8000" in caddy
    assert "redir /shop/admin https://shop.pushok.shop/admin 302" in caddy
    assert "redir /shop/login https://shop.pushok.shop/login?" in caddy
    assert "reverse_proxy pushok-id-api-1:8088" in caddy
    assert "ads.pushok.shop {\n    reverse_proxy mtproxy-pushok-api-1:8000" in caddy
    assert "PUBLIC_URL=https://shop.pushok.shop\n" in dotenv
    assert "Редакция от 27 ноября 2026 года\nТекст в два ряда" in dotenv


@pytest.mark.parametrize("old_env", [
    "PUBLIC_URL=https://example.com/shop\n",
    "PUBLIC_URL=https://pushok.shop/shop\nPUBLIC_URL=https://pushok.shop/shop\n",
])
def test_unexpected_env_does_not_produce_changes(tmp_path, old_env):
    result = render(tmp_path, env=old_env)
    assert result.returncode != 0
    assert not (tmp_path / "shop.env.new").exists()


def test_unexpected_caddy_does_not_modify_original(tmp_path):
    original = CADDY.replace("rewrite * /shop{uri}", "rewrite * /legacy{uri}")
    result = render(tmp_path, config=original)
    assert result.returncode != 0
    assert (tmp_path / "Caddyfile").read_text() == original
    assert not (tmp_path / "Caddyfile.new").exists()
