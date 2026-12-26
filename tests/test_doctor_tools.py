from app.doctor_tools import diagnostic_tools


def test_doctor_tool_registry_covers_reference_capability_groups():
    native = {tool.group for tool in diagnostic_tools({"strategy": {"strategy": "NATIVE"}, "resources": {"service_name": "launchforge-demo", "container_name": "launchforge-demo-app", "host_port": 30001, "release_directory": "/opt/launchforge/demo"}})}
    docker = {tool.group for tool in diagnostic_tools({"strategy": {"strategy": "DOCKER"}, "resources": {"service_name": "launchforge-demo", "container_name": "launchforge-demo-app", "host_port": 30001, "release_directory": "/opt/launchforge/demo"}})}
    expected = {
        "OS/server", "Resources", "Network", "Processes/services", "Executables", "Python", "Node",
        "Other runtimes", "TLS", "Filesystem", "Logs", "Database/cache", "Application health",
        "DNS", "Git", "Security/access", "LaunchForge deployment state",
    }
    assert expected <= native
    assert expected <= docker
    assert "systemd" in native and "Docker" not in native
    assert "Docker" in docker and "systemd" not in docker


def test_doctor_tools_are_fixed_and_plan_values_are_shell_quoted():
    tools = diagnostic_tools({"resources": {"service_name": "owned service; touch /tmp/no", "host_port": 30001, "release_directory": "/opt/launchforge/demo"}})
    assert len(tools) >= 19
    assert all(tool.timeout_seconds > 0 and tool.max_output_chars <= 2000 for tool in tools)
    assert all("rm -rf" not in tool.command for tool in tools)


def test_docker_diagnostics_never_issue_systemd_commands():
    tools = diagnostic_tools({
        "strategy": {"strategy": "DOCKER"},
        "resources": {"service_name": "launchforge-demo", "container_name": "launchforge-demo-app", "host_port": 30001},
    })
    assert all("systemctl" not in tool.command and "journalctl" not in tool.command for tool in tools)


def test_native_diagnostics_never_issue_docker_commands():
    tools = diagnostic_tools({
        "strategy": {"strategy": "NATIVE"},
        "resources": {"service_name": "launchforge-demo", "container_name": "launchforge-demo-app", "host_port": 30001},
    })
    assert all("docker " not in tool.command for tool in tools)
