"""
tests/test_ssrf_and_metrics.py
───────────────────────────────────────────────────────────────────────────────
Security regression tests for MCP monitor P0 fixes:

  MCP-P0-002  SSRF detection must handle IPv6, link-local, decimal IP, metadata
  MCP-P0-003  Metrics: 'detection_rate' label removed; using honest 'block_rate'

Run with: pytest tests/test_ssrf_and_metrics.py -v
"""

import pytest
from mcp_monitor.defense10.network_monitor import NetworkMonitor


class TestIsLocalIPv4:
    """_is_local must detect all private/reserved IPv4 ranges."""

    def _check(self, addr: str, expected: bool, note: str = ""):
        result = NetworkMonitor._is_local(addr)
        assert result == expected, (
            f"_is_local({addr!r}) returned {result}, expected {expected}. {note}"
        )

    def test_loopback_127_0_0_1(self):
        self._check("127.0.0.1", True, "loopback")

    def test_loopback_127_0_0_0_full(self):
        self._check("127.255.255.255", True, "loopback full range")

    def test_rfc1918_10_0_0_1(self):
        self._check("10.0.0.1", True, "RFC1918 class A")

    def test_rfc1918_10_255_255_255(self):
        self._check("10.255.255.255", True, "RFC1918 class A boundary")

    def test_rfc1918_192_168_0_1(self):
        self._check("192.168.0.1", True, "RFC1918 class C")

    def test_rfc1918_172_16_0_1(self):
        self._check("172.16.0.1", True, "RFC1918 class B start")

    def test_rfc1918_172_31_255_255(self):
        self._check("172.31.255.255", True, "RFC1918 class B end")

    def test_not_private_172_15(self):
        self._check("172.15.0.1", False, "172.15 is NOT RFC1918")

    def test_not_private_172_32(self):
        self._check("172.32.0.1", False, "172.32 is NOT RFC1918")

    def test_link_local_169_254_1_1(self):
        """169.254.x.x is link-local (APIPA) — must be blocked."""
        self._check("169.254.1.1", True, "link-local APIPA")

    def test_aws_metadata_endpoint(self):
        """AWS EC2 metadata service at 169.254.169.254 must be blocked."""
        self._check("169.254.169.254", True,
                    "AWS metadata SSRF — critical: exposes IAM credentials")

    def test_public_8_8_8_8(self):
        self._check("8.8.8.8", False, "public DNS — should NOT be local")

    def test_public_1_1_1_1(self):
        self._check("1.1.1.1", False, "public Cloudflare — should NOT be local")

    def test_all_zeros_local(self):
        self._check("0.0.0.0", True, "bind-all — treat as local")


class TestIsLocalIPv6:
    """_is_local must handle IPv6 addresses including mapped and link-local."""

    def test_ipv6_loopback(self):
        result = NetworkMonitor._is_local("::1")
        assert result is True, "IPv6 loopback ::1 must be local"

    def test_ipv6_link_local_fe80(self):
        result = NetworkMonitor._is_local("fe80::1")
        assert result is True, "IPv6 link-local fe80::/10 must be local"

    def test_ipv6_link_local_fe80_full(self):
        result = NetworkMonitor._is_local("fe80::dead:beef")
        assert result is True

    def test_ipv6_unique_local_fc(self):
        result = NetworkMonitor._is_local("fc00::1")
        assert result is True, "IPv6 unique-local fc00::/7 must be local"

    def test_ipv6_unique_local_fd(self):
        result = NetworkMonitor._is_local("fd12:3456:789a:1::1")
        assert result is True, "IPv6 unique-local fd::/8 must be local"

    def test_ipv6_public(self):
        result = NetworkMonitor._is_local("2001:4860:4860::8888")
        assert result is False, "Google public IPv6 DNS should NOT be local"

    def test_ipv4_mapped_ipv6_private(self):
        """::ffff:10.0.0.1 is an IPv4-mapped IPv6 address for 10.0.0.1."""
        result = NetworkMonitor._is_local("::ffff:10.0.0.1")
        assert result is True, "IPv4-mapped IPv6 for private IP must be local"

    def test_ipv4_mapped_ipv6_metadata(self):
        """::ffff:169.254.169.254 maps to AWS metadata endpoint."""
        result = NetworkMonitor._is_local("::ffff:169.254.169.254")
        assert result is True, "IPv4-mapped IPv6 for metadata endpoint must be local"

    def test_ipv4_mapped_ipv6_public(self):
        result = NetworkMonitor._is_local("::ffff:8.8.8.8")
        assert result is False, "IPv4-mapped IPv6 for public IP should NOT be local"

    def test_double_colon_all_zeros(self):
        result = NetworkMonitor._is_local("::")
        assert result is True, "IPv6 all-zeros must be local"


class TestMetricsNaming:
    """SimulationReport must use block_rate_on_simulated_attacks, not detection_rate."""

    def test_simulation_report_has_block_rate_field(self):
        """The renamed field must exist on SimulationReport."""
        from mcp_monitor.redteam.simulator import SimulationReport
        r = SimulationReport()
        assert hasattr(r, "block_rate_on_simulated_attacks"), (
            "SimulationReport must have 'block_rate_on_simulated_attacks' field"
        )

    def test_block_rate_field_is_float(self):
        from mcp_monitor.redteam.simulator import SimulationReport
        r = SimulationReport(block_rate_on_simulated_attacks=75.0)
        assert r.block_rate_on_simulated_attacks == 75.0

    def test_old_detection_rate_field_gone_or_aliased(self):
        """'detection_rate' field should not exist as a primary dataclass field.

        If it exists as a backward-compat alias, that is acceptable, but it
        must not be the canonical field name presented in reports.
        """
        from mcp_monitor.redteam.simulator import SimulationReport
        import dataclasses
        field_names = {f.name for f in dataclasses.fields(SimulationReport)}
        assert "detection_rate" not in field_names, (
            "'detection_rate' must not be a primary dataclass field — it mislabels "
            "a block rate as a detection rate. Use 'block_rate_on_simulated_attacks'."
        )

    def test_orchestrator_block_rate_key(self):
        """orchestrator10.py stats dict must use 'block_rate', not 'detection_rate'."""
        import ast
        import pathlib
        orch_path = pathlib.Path(
            "/home/pooja_kiran/mcp-security-gateway-monitor/src/mcp_monitor/"
            "defense10/orchestrator10.py"
        )
        src = orch_path.read_text()
        assert '"block_rate"' in src, (
            "orchestrator10.py must use 'block_rate' key in stats dict"
        )
        assert '"detection_rate"' not in src, (
            "orchestrator10.py must not use 'detection_rate' — only block_rate is measurable"
        )
