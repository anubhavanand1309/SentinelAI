@echo off
REM Runs the whole SentinelAI pipeline in order. Stops at the first error.
REM Run from the SentinelAI folder after:  py download_data.py
REM (baseline_models.py is separate and optional)

py prepare_data.py || goto :error
py build_windows.py || goto :error
py window_models.py || goto :error
py detection_layers.py || goto :error
py diagnose_attack_windows.py || goto :error
py build_incidents.py || goto :error
echo.
echo All done. Open results\timeline_report.md or run:  py -m streamlit run dashboard.py
goto :eof

:error
echo.
echo A step failed. Copy the error message above and paste it into the chat.
exit /b 1
