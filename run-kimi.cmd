@echo off
set "ROOT=%~dp0"
set "PATH=D:\Tools\uv;D:\Tools\go\bin;%PATH%"
set "PYTHONIOENCODING=utf-8"
chcp 65001 >nul
cd /d "%ROOT%kimi-cli-for-xbow"
uv run kimi --mcp-config-file "%ROOT%mcp.json" %*
