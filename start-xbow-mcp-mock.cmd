@echo off
set "ROOT=%~dp0"
set "PATH=D:\Tools\go\bin;D:\Tools\uv;%PATH%"
cd /d "%ROOT%ez-xbow-platform-mcp"
go run . --mock -listen 127.0.0.1:8080 -mock-dir ".\cmd\mock-challenges" -dockerfile-dir ".\cmd\Dockerfile" %*
