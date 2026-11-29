import pathlib
import py_compile
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent / "deploy"


def test_deploy_scripts_syntax(tmp_path):
    r_sh = subprocess.run(["sh", "-n", str(ROOT / "kur.sh")], capture_output=True, text=True)
    assert r_sh.returncode == 0, r_sh.stderr

    pyc = tmp_path / "nexguard-engel.pyc"
    py_compile.compile(str(ROOT / "nexguard-engel"), cfile=str(pyc), doraise=True)
    assert pyc.exists()


def test_systemd_units_have_required_sections():
    units = list(ROOT.glob("nexguard-*.*"))
    assert units
    for unit in units:
        txt = unit.read_text(encoding="utf-8")
        if unit.suffix == ".service":
            assert "[Unit]" in txt and "[Service]" in txt, unit.name
        elif unit.suffix == ".path":
            assert "[Unit]" in txt and "[Path]" in txt and "[Install]" in txt, unit.name
        elif unit.suffix == ".timer":
            assert "[Unit]" in txt and "[Timer]" in txt and "[Install]" in txt, unit.name
