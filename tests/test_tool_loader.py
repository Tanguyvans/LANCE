"""Tests for YAML tool loader and generated functions."""

from __future__ import annotations

import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from src.agent.tools.tool_loader import (
    load_tool_yaml,
    build_input_schema,
    build_subprocess_function,
    load_all_tools,
    register_python_handler,
    filter_unavailable_tools,
    DEFINITIONS_DIR,
)


class TestLoadToolYaml:
    """Test YAML parsing and validation."""

    def test_load_nmap(self):
        data = load_tool_yaml(DEFINITIONS_DIR / "nmap.yaml")
        assert data["name"] == "nmap_scan"
        assert data["command"] == "nmap"
        assert data["enabled"] is True
        assert len(data["parameters"]) == 5

    def test_load_ssh_audit(self):
        data = load_tool_yaml(DEFINITIONS_DIR / "ssh_audit.yaml")
        assert data["name"] == "ssh_audit"
        assert data["command"] == "ssh-audit"

    def test_load_nvd_lookup_python_handler(self):
        data = load_tool_yaml(DEFINITIONS_DIR / "nvd_lookup.yaml")
        assert data["handler"] == "python"
        assert "command" not in data or data.get("command") is None

    def test_missing_keys_raises(self, tmp_path):
        bad_yaml = tmp_path / "bad.yaml"
        bad_yaml.write_text("name: bad_tool\n")
        with pytest.raises(ValueError, match="missing keys"):
            load_tool_yaml(bad_yaml)


class TestBuildInputSchema:
    """Test JSON Schema generation from YAML parameters."""

    def test_nmap_schema(self):
        data = load_tool_yaml(DEFINITIONS_DIR / "nmap.yaml")
        schema = build_input_schema(data)
        assert schema["type"] == "object"
        assert "target" in schema["properties"]
        assert "ports" in schema["properties"]
        assert schema["required"] == ["target"]

    def test_mqtt_schema_has_defaults(self):
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        schema = build_input_schema(data)
        assert "MQTT/TCP only" in data["description"]
        assert "not WebSocket" in data["description"]
        assert schema["properties"]["topic"]["default"] == "#"
        assert schema["properties"]["count"]["default"] == 10
        assert schema["properties"]["port"] == {
            "type": "integer",
            "description": "MQTT over TCP broker port (integer 1-65535; default: 1883)",
            "default": 1883,
            "minimum": 1,
            "maximum": 65535,
        }
        assert schema["additionalProperties"] is False

    def test_nmap_schema_required_field(self):
        """Nmap target must be required, ports optional."""
        data = load_tool_yaml(DEFINITIONS_DIR / "nmap.yaml")
        schema = build_input_schema(data)
        assert "target" in schema["required"]
        assert "ports" not in schema["required"]


class TestBuildSubprocessFunction:
    """Test auto-generated subprocess functions."""

    @patch("src.agent.tools.recon_tools._run")
    def test_nmap_positional(self, mock_run):
        mock_run.return_value = {"stdout": "ok", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "nmap.yaml")
        fn = build_subprocess_function(data)
        result = fn(target="192.168.88.1")
        mock_run.assert_called_once()
        cmd = mock_run.call_args[0][0]
        assert cmd == [
            "nmap", "-sV", "-T4", "--version-intensity", "2",
            "--max-retries=1", "--script-timeout", "10s", "192.168.88.1",
        ]

    @patch("src.agent.tools.recon_tools._run")
    def test_nmap_with_ports(self, mock_run):
        mock_run.return_value = {"stdout": "ok", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "nmap.yaml")
        fn = build_subprocess_function(data)
        fn(target="192.168.88.1", ports="22,80")
        cmd = mock_run.call_args[0][0]
        assert cmd == [
            "nmap", "-sV", "-T4", "--version-intensity", "2",
            "--max-retries=1", "--script-timeout", "10s",
            "-p", "22,80", "192.168.88.1",
        ]

    @patch("src.agent.tools.recon_tools._run")
    def test_curl_positional(self, mock_run):
        mock_run.return_value = {"stdout": "ok", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "curl_headers.yaml")
        fn = build_subprocess_function(data)
        fn(url="http://192.168.88.1")
        cmd = mock_run.call_args[0][0]
        assert cmd == ["curl", "-q", "-s", "-D", "-", "--max-time", "10", "--max-redirs", "0", "--globoff", "--path-as-is", "http://192.168.88.1"]

    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_flags_and_defaults(self, mock_run):
        mock_run.return_value = {"stdout": "ok", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)
        fn(broker="192.168.88.100")
        cmd = mock_run.call_args[0][0]
        assert cmd[:3] == ["mosquitto_sub", "-F", "%j"]
        # Deterministic client settings: brokers may reject the build-dependent
        # default identifier/protocol (CONNACK identifier rejected).
        for flag, value in (("-V", "mqttv311"), ("-I", "lance-listener-"), ("-k", "30")):
            index = cmd.index(flag)
            assert cmd[index:index + 2] == [flag, value]
        assert "-h" in cmd
        assert "192.168.88.100" in cmd
        assert "-t" in cmd
        assert "#" in cmd
        assert "-C" in cmd
        assert "10" in cmd
        port_index = cmd.index("-p")
        assert cmd[port_index:port_index + 2] == ["-p", "1883"]

    @pytest.mark.parametrize("port, expected", [(1884, "1884"), (9001, "9001"), ("9001", "9001")])
    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_passes_explicit_tcp_port_and_attests_effective_values(
        self, mock_run, port, expected
    ):
        mock_run.return_value = {"stdout": "message", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)

        result = json.loads(fn(broker="broker.example", port=port, topic="sensors/#"))

        command = mock_run.call_args.args[0]
        port_index = command.index("-p")
        assert command[port_index:port_index + 2] == ["-p", expected]
        assert result["execution_attestation"] == {
            "protocol": "TCP",
            "host": "broker.example",
            "port": int(expected),
            "topic": "sensors/#",
            "output_format": "mosquitto-json-v1",
        }

    @pytest.mark.parametrize("port", [None, True, False, 1883.0, 0, 65536, "-p", "1.0", " 1883"])
    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_rejects_invalid_ports_before_execution(self, mock_run, port):
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)

        result = json.loads(fn(broker="broker.example", port=port))

        assert result["error_kind"] == "invalid_tool_arguments"
        assert result["return_code"] == 2
        mock_run.assert_not_called()

    @pytest.mark.parametrize("kwargs", [
        {},
        {"broker": None},
        {"broker": ""},
        {"broker": "   "},
        {"broker": "broker.example", "topic": None},
        {"broker": "broker.example", "topic": ""},
    ])
    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_rejects_missing_or_empty_broker_and_topic(self, mock_run, kwargs):
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)

        result = json.loads(fn(**kwargs))

        assert result["error_kind"] == "invalid_tool_arguments"
        mock_run.assert_not_called()

    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_rejects_unbounded_digit_string_without_launching(self, mock_run):
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)

        result = json.loads(fn(broker="broker.example", port="1" * 5000))

        assert result["error_kind"] == "invalid_tool_arguments"
        mock_run.assert_not_called()

    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_attestation_tracks_flag_positions_for_flag_like_values(self, mock_run):
        mock_run.return_value = {"stdout": "ok", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)

        result = json.loads(fn(broker="-p", topic="-h", port=9001))

        assert result["execution_attestation"] == {
            "protocol": "TCP",
            "host": "-p",
            "port": 9001,
            "topic": "-h",
            "output_format": "mosquitto-json-v1",
        }

    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_rejects_unknown_kwargs_without_echoing_values(self, mock_run):
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)

        result_text = fn(
            broker="broker.example",
            unexpected_secret="super-secret-password",
        )
        result = json.loads(result_text)

        assert result["error_kind"] == "invalid_tool_arguments"
        assert "unexpected_secret" not in result_text
        assert "super-secret-password" not in result_text
        mock_run.assert_not_called()

    @patch("src.agent.tools.recon_tools._run")
    def test_ssh_audit_port_suffix(self, mock_run):
        mock_run.return_value = {"stdout": "ok", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "ssh_audit.yaml")
        fn = build_subprocess_function(data)
        fn(host="192.168.88.1")
        cmd = mock_run.call_args[0][0]
        assert "192.168.88.1:22" in cmd

    @patch("src.agent.tools.recon_tools._run")
    def test_ssh_audit_preserves_connection_failure_diagnostic(self, mock_run):
        diagnostic = "[exception] did not receive banner: Connection reset by peer"
        mock_run.return_value = {"stdout": diagnostic, "stderr": "", "return_code": 1}
        fn = build_subprocess_function(load_tool_yaml(DEFINITIONS_DIR / "ssh_audit.yaml"))
        result = json.loads(fn(host="192.0.2.10", port=2222))
        assert result["stdout"] == diagnostic
        assert result["return_code"] == 1

    @patch("src.agent.tools.recon_tools._run")
    def test_ssh_audit_keeps_server_algorithms_without_connection_rate_test(self, mock_run):
        rows = "(gen) banner: SSH-2.0-OpenSSH_10.0\n(kex) curve25519-sha256\n(enc) aes128-cbc -- [warn] weak cipher mode"
        mock_run.return_value = {"stdout": rows, "stderr": "", "return_code": 2}
        fn = build_subprocess_function(load_tool_yaml(DEFINITIONS_DIR / "ssh_audit.yaml"))
        result = json.loads(fn(host="192.0.2.10"))
        assert result["stdout"] == rows
        assert result["return_code"] == 2
        assert "--skip-rate-test" in mock_run.call_args.args[0]

    @patch("src.agent.tools.recon_tools._run")
    def test_function_returns_json(self, mock_run):
        mock_run.return_value = {"stdout": "test", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "nmap.yaml")
        fn = build_subprocess_function(data)
        result = fn(target="192.168.88.1")
        parsed = json.loads(result)
        assert parsed["stdout"] == "test"
        assert parsed["return_code"] == 0

    @patch("src.agent.tools.recon_tools._run")
    def test_mysql_query_uses_explicit_passwordless_tcp_probe(self, mock_run):
        mock_run.return_value = {
            "stdout": "root@192.0.2.17\troot@%",
            "stderr": "",
            "return_code": 0,
        }
        data = load_tool_yaml(DEFINITIONS_DIR / "mysql_query.yaml")
        fn = build_subprocess_function(data)
        result = json.loads(fn(
            host="192.0.2.17", port=3306, user="root",
            query="SELECT USER(), CURRENT_USER();", skip_ssl=True,
        ))

        command = mock_run.call_args.args[0]
        assert command[:5] == [
            "mysql", "--no-defaults", "--protocol=TCP", "--skip-password", "--connect-timeout=5",
        ]
        port_index = command.index("-P")
        assert command[port_index:port_index + 2] == ["-P", "3306"]
        assert result["execution_attestation"] == {
            "protocol": "TCP", "host": "192.0.2.17", "port": 3306,
            "user": "root", "query": "SELECT USER(), CURRENT_USER();",
            "no_defaults": True, "protocol_tcp": True, "empty_password_cli": True,
        }

        json.loads(fn(
            host="192.0.2.17", user="root",
            query="SELECT USER(), CURRENT_USER();", skip_ssl=True,
        ))
        command_without_port = mock_run.call_args.args[0]
        port_index = command_without_port.index("-P")
        assert command_without_port[port_index:port_index + 2] == ["-P", "3306"]

    @patch("src.agent.tools.recon_tools._run")
    def test_ssh_login_accepts_structured_arguments(self, mock_run):
        mock_run.return_value = {"stdout": "uid=1000(admin)", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "ssh_login.yaml")
        fn = build_subprocess_function(data)

        result = fn(ip="192.0.2.10", user="admin", password="admin", command="id")

        cmd = mock_run.call_args[0][0]
        assert cmd[:4] == ["sshpass", "-p", "admin", "ssh"]
        assert "UserKnownHostsFile=/dev/null" in cmd
        assert cmd[-2:] == ["admin@192.0.2.10", "id"]
        assert "bash" not in cmd
        assert json.loads(result)["return_code"] == 0

    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_preserves_fresh_values_on_every_call(self, mock_run):
        mock_run.side_effect = [
            {"stdout": 'sensors/temp {"temp":1}', "stderr": "", "return_code": 0},
            {"stdout": 'sensors/temp {"temp":999}', "stderr": "", "return_code": 0},
            {"stdout": 'sensors/temp {"temp":999}', "stderr": "", "return_code": 0},
        ]
        definition = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(definition)

        first = json.loads(fn(broker="192.0.2.10", topic="sensors/#"))
        replayed = json.loads(fn(broker="192.0.2.10", topic="sensors/#"))
        fresh = json.loads(fn(broker="192.0.2.10", topic="sensors/#"))

        assert first["stdout"] == 'sensors/temp {"temp":1}'
        assert replayed["stdout"] == 'sensors/temp {"temp":999}'
        assert "cache_replayed" not in replayed
        assert fresh["stdout"] == 'sensors/temp {"temp":999}'
        assert "cache_replayed" not in fresh

        assert first["execution_attestation"] == replayed["execution_attestation"] == fresh["execution_attestation"]

    @patch("src.agent.tools.recon_tools._run")
    def test_mqtt_attestation_does_not_include_credentials(self, mock_run):
        mock_run.return_value = {"stdout": "ok", "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        fn = build_subprocess_function(data)

        result_text = fn(
            broker="broker.example",
            username="alice",
            password="super-secret-password",
        )
        result = json.loads(result_text)

        assert result["execution_attestation"] == {
            "protocol": "TCP",
            "host": "broker.example",
            "port": 1883,
            "topic": "#",
            "output_format": "mosquitto-json-v1",
        }
        assert "alice" not in json.dumps(result["execution_attestation"])
        assert "super-secret-password" not in json.dumps(result["execution_attestation"])

    @patch("src.agent.tools.recon_tools._run")
    def test_legacy_output_never_receives_json_framing_attestation(self, mock_run):
        raw = '{"topic":"fixture","payload":"looks like JSON"}\n'
        mock_run.return_value = {"stdout": raw, "stderr": "", "return_code": 0}
        data = load_tool_yaml(DEFINITIONS_DIR / "mqtt_listen.yaml")
        data["args"] = ["-v"]
        result = json.loads(build_subprocess_function(data)(broker="192.0.2.1", topic="%j"))
        assert result["stdout"] == raw
        assert "output_format" not in result["execution_attestation"]


class TestLoadAllTools:
    """Test loading all tools from the definitions directory."""

    def test_loads_all_enabled(self):
        tools = load_all_tools()
        names = {t["name"] for t in tools}
        assert "nmap_scan" in names
        assert "ssh_audit" in names
        assert "curl_headers" in names
        assert "mqtt_listen" in names
        assert "nvd_lookup" in names

    def test_all_have_required_fields(self):
        tools = load_all_tools()
        for tool in tools:
            assert "name" in tool
            assert "description" in tool
            assert "input_schema" in tool

    def test_python_handler_has_no_function(self):
        tools = load_all_tools()
        nvd = next(t for t in tools if t["name"] == "nvd_lookup")
        assert nvd["function"] is None

    def test_redis_tool_uses_native_handler_and_survives_missing_cli(self):
        definition = load_tool_yaml(DEFINITIONS_DIR / "redis_cmd.yaml")
        assert definition["handler"] == "python"
        assert "command" not in definition

        from src.agent.tools.recon_tools import RECON_TOOLS

        redis_tool = next(tool for tool in RECON_TOOLS if tool["name"] == "redis_cmd")
        assert callable(redis_tool["function"])
        available, unavailable = filter_unavailable_tools([redis_tool])
        assert [tool["name"] for tool in available] == ["redis_cmd"]
        assert "redis_cmd" not in unavailable


class TestRedisHandler:
    def test_redis_handler_sends_resp_and_renders_array(self):
        from src.agent.tools.recon_tools import redis_cmd

        class FakeSocket:
            def __init__(self):
                self.sent = b""

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def settimeout(self, _timeout):
                pass

            def sendall(self, payload):
                self.sent = payload

            def makefile(self, _mode):
                return io.BytesIO(b"*2\r\n$4\r\nkey1\r\n$4\r\nkey2\r\n")

        fake = FakeSocket()
        with patch(
            "src.agent.tools.recon_tools.socket.create_connection",
            return_value=fake,
        ):
            result = json.loads(redis_cmd("192.0.2.10", command="KEYS *"))

        assert result["return_code"] == 0
        assert result["stdout"] == "key1\nkey2"
        assert fake.sent.startswith(b"*2\r\n$4\r\nKEYS\r\n$1\r\n*\r\n")

    def test_subprocess_tools_have_function(self):
        tools = load_all_tools()
        nmap = next(t for t in tools if t["name"] == "nmap_scan")
        assert nmap["function"] is not None
        assert callable(nmap["function"])

    def test_disabled_tool_skipped(self, tmp_path):
        yaml_content = (
            "name: test_disabled\n"
            "command: echo\n"
            "enabled: false\n"
            "description: test\n"
            "parameters:\n"
            "  - name: msg\n"
            "    type: string\n"
            "    description: message\n"
            "    required: true\n"
        )
        (tmp_path / "disabled.yaml").write_text(yaml_content)
        tools = load_all_tools(tmp_path)
        assert len(tools) == 0

    def test_empty_directory(self, tmp_path):
        tools = load_all_tools(tmp_path)
        assert tools == []


class TestFilterUnavailableTools:
    def test_filters_missing_command_and_python_module(self):
        tools = [
            {"name": "present", "command": "sh"},
            {"name": "missing", "command": "not-installed-lance-tool"},
            {"name": "module-missing", "requires_modules": ("not_a_real_lance_module",)},
        ]

        filtered, unavailable = filter_unavailable_tools(tools)

        assert [tool["name"] for tool in filtered] == ["present"]
        assert unavailable == {
            "missing": "missing_command:not-installed-lance-tool",
            "module-missing": "missing_python_module:not_a_real_lance_module",
        }


class TestRegisterPythonHandler:
    """Test attaching Python functions to YAML-defined tools."""

    def test_register_existing(self):
        tools = load_all_tools()
        dummy = lambda query: "test"  # noqa: E731
        register_python_handler(tools, "nvd_lookup", dummy)
        nvd = next(t for t in tools if t["name"] == "nvd_lookup")
        assert nvd["function"] is dummy

    def test_register_unknown_raises(self):
        tools = load_all_tools()
        with pytest.raises(KeyError, match="nonexistent"):
            register_python_handler(tools, "nonexistent", lambda: None)


class TestExpectedTools:
    """Verify all expected tools are present in YAML definitions."""

    def test_tool_count(self):
        tools = load_all_tools()
        assert len(tools) == 46

    def test_expected_names(self):
        names = {t["name"] for t in load_all_tools()}
        expected_sw = {
            "nmap_scan", "nmap_discovery", "arp_scan", "ssh_audit",
            "curl_headers", "mqtt_listen", "nvd_lookup", "modbus_scan",
            "traceroute",
        }
        expected_exploit = {
            "ssh_login", "ssh_exec", "mysql_query", "telnet_connect",
            "ftp_list", "http_get", "redis_cmd", "try_credential",
            "modbus_write",
        }
        expected_hw = {"hackrf_capture", "flipper_zero", "exploit_iot_kit", "proxmark3"}
        # New offensive/recon tools added by the agent-tools-expansion PR.
        expected_new_offensive = {
            "sqlmap", "gobuster_dir", "whatweb", "nuclei_scan",
            "nikto_scan", "wpscan", "searchsploit", "dig_query",
            "smbclient_list", "enum4linux", "nxc_validate",
            "openssl_inspect", "ysoserial_payload",
        }
        expected_new_python = {
            "python_exec", "http_request", "tcp_send", "udp_send", "mtls_request",
            "tls_inspect", "decode_value", "mqtt_ws_listen", "mqtt_acl_probe",
            "archive_inspect", "crypto_compute",
        }
        expected = (
            expected_sw | expected_exploit | expected_hw
            | expected_new_offensive | expected_new_python
        )
        assert names == expected

    def test_hardware_tools_flagged(self):
        tools = load_all_tools()
        hw_tools = [t for t in tools if t.get("hardware")]
        assert len(hw_tools) == 4
        hw_names = {t["name"] for t in hw_tools}
        assert hw_names == {"hackrf_capture", "flipper_zero", "exploit_iot_kit", "proxmark3"}

    def test_hardware_tools_have_function(self):
        tools = load_all_tools()
        for t in tools:
            if t.get("hardware"):
                assert t["function"] is not None
                assert callable(t["function"])
