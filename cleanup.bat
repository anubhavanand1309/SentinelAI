@echo off
REM Tidies the SentinelAI folder. Safe to run more than once. Run from the SentinelAI folder.
if exist check_data.py del check_data.py
if exist GeneratedLabelledFlows.md5 del GeneratedLabelledFlows.md5
if exist download_one.py del download_one.py
if not exist tools mkdir tools
for %%f in (explore_basic.py diagnose_timestamps.py inspect_parquet.py) do if exist %%f move %%f tools >nul
echo Folder tidied. Exploration scripts are now in tools\  (run them from this folder: py tools\explore_basic.py)
