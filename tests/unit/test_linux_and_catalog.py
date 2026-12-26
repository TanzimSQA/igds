"""Unit tests for cross-Linux distro detection, WSL parser, catalog integrity, and install plans."""
from __future__ import annotations

from adapters.registry import ToolRegistry
from core.install_manager import InstallManager
from integrations.linux_compat import LinuxEnvInfo, detect_package_managers_from_map, format_install_command, parse_os_release
from integrations.wsl.detector import parse_wsl_list_output


def test_catalog_has_all_49_kali_entries_and_accurate_licenses():
    reg = ToolRegistry()
    kali_tools = [t for t in reg.catalog if t.get("source_group") == "kali_baseline"]
    assert len(kali_tools) == 49
    assert reg.get_tool("nmap")["license"] == "Nmap-NPSL"
    assert reg.get_tool("maltego")["license"] == "Proprietary-Freeware"
    assert reg.get_tool("masscan")["restricted"] is True
    assert reg.get_tool("fragrouter")["restricted"] is True
    assert reg.get_tool("hping3")["restricted"] is True


def test_parse_os_release_and_package_managers():
    os_rel = 'ID=fedora\nPRETTY_NAME="Fedora Linux 41"\nVERSION_ID=41\n'
    parsed = parse_os_release(os_rel)
    assert parsed["ID"] == "fedora"
    pms, primary = detect_package_managers_from_map({"dnf": True, "flatpak": True})
    assert primary == "dnf"
    assert "flatpak" in pms
    assert "dnf install" in format_install_command("dnf", "nmap")
    assert "pacman -S" in format_install_command("pacman", "nmap")
    assert "zypper install" in format_install_command("zypper", "nmap")


def test_install_manager_respects_distro_packages():
    reg = ToolRegistry()
    nmap = reg.get_tool("nmap")
    fedora = LinuxEnvInfo(is_linux=True, distro_id="fedora", distro_name="Fedora", primary_package_manager="dnf")
    plan = InstallManager.plan_for_tool(nmap, fedora)
    assert plan.available_in_distro is True
    assert "sudo dnf install -y nmap" == plan.command

    frag = reg.get_tool("fragrouter")
    plan_f = InstallManager.plan_for_tool(frag, fedora)
    assert plan_f.available_in_distro is False


def test_wsl_list_parser_any_distro_name():
    sample = "  NAME            STATE           VERSION\n* Ubuntu-24.04    Running         2\n  my-kali-lab     Stopped         2\n"
    distros = parse_wsl_list_output(sample)
    assert len(distros) == 2
    assert distros[0].is_ubuntu is True
    assert distros[1].name == "my-kali-lab"
    assert distros[1].is_kali is True
