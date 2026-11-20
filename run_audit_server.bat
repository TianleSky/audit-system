@echo off
cd /d D:\Tools\AI\Aisast\audit-system
set PYTHONPATH=D:\Tools\AI\Aisast\audit-system;D:\Tools\AI\Aisast\audit-system\_site
python start.py --port 7788 > D:\Tools\AI\Aisast\audit-server.log 2>&1
